//! Explicit native-content operations; networking is delegated to the protected agent runtime.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use volparossa_content::{
    CacheLimits, ChunkStore, MAX_MANIFEST_BYTES, MAX_OBJECT_BYTES, MAX_SOURCES,
    MAX_VALIDITY_SECONDS, Metadata, Publication, SignedManifest, Validity,
};
use volparossa_identity::IdentityStore;
use zeroize::Zeroizing;

#[cfg(feature = "compute")]
pub(crate) mod agent_artifact;
mod browser_download;
mod custody;
mod filter_serve;
mod filter_snapshot;
mod fixture_correlation;
mod handoff;
mod https_download;
mod mailbox;
mod named_download;
#[cfg(feature = "compute")]
pub(crate) mod peer_update;
#[cfg(feature = "compute")]
pub(crate) mod policy_bundle;
#[cfg(feature = "compute")]
pub(crate) mod policy_decision;
#[cfg(feature = "compute")]
pub(crate) mod policy_exchange;
mod private_message;
mod provider_activity;
mod reviewed_input;
pub(crate) use private_message::Unlock as IdentityUnlock;
pub(crate) mod public_text;
mod retain;
mod site;
#[cfg(feature = "compute")]
pub(crate) mod source_catalog;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    #[cfg(feature = "compute")]
    /// Pack a trained adapter or retrieve an authenticated adapter/dataset pair from peers.
    #[command(subcommand)]
    Agent(agent_artifact::Command),
    /// Pack explicit static website assets or open a publisher-authenticated site from peers.
    #[command(subcommand)]
    Site(site::Command),
    /// Explicit two-provider encrypted mailbox invitations, deposits and inbox retrieval.
    #[command(subcommand)]
    Mailbox(mailbox::Command),
    /// Deposit or inspect original public publications at independently selected providers.
    #[command(subcommand)]
    Custody(custody::Command),
    /// Maintain owner-authorized public copies using discovered providers and fresh custody receipts.
    Retain(Box<retain::Options>),
    /// Chunk and sign a local file; optionally contribute it through the configured agent.
    Publish(Publish),
    /// Re-offer an existing signed public manifest and owned cache without signing again.
    Contribute(Contribute),
    /// Show the public message-recipient key of an existing encrypted node identity.
    RecipientKey(private_message::Unlock),
    /// Encrypt and sign an explicit message into a local cache; use serve to distribute it.
    PublishMessage(private_message::PublishMessage),
    /// Verify and decrypt cached message chunks to a new private output file.
    OpenMessage(private_message::OpenMessage),
    /// Copy private-message ciphertext (or explicit --public-content) into a new agent cache.
    Import(handoff::Handoff),
    /// Copy private-message ciphertext (or explicit --public-content) into your new local cache.
    Export(handoff::Handoff),
    /// Verify and reconstruct from explicitly supplied local caches; no network retrieval.
    Assemble(Assemble),
    /// Register a publication with the agent and explicitly start its public content service.
    Serve(Serve),
    /// Ask the agent to discover providers and retrieve through real protected MPTCP routes.
    Fetch(Fetch),
    /// Resolve an explicit public publisher/name and stream verified bytes to your new local file.
    FetchName(named_download::Options),
    /// Fetch one explicitly authorized immutable public domain-block snapshot; no browser changes.
    ///
    /// Accepts only ||lowercase.domain^ rules, blank lines and an optional first-line
    /// [Adblock Plus 2.0] header, at most 1 MiB and 4096 rules. No comments, options,
    /// exceptions, scriptlets, remote includes or preprocessing directives are supported.
    FilterSnapshot(Box<filter_snapshot::Options>),
    /// Explicit same-owner read-only broker for one independently authorized public filter snapshot.
    FilterServe(Box<filter_serve::Options>),
    /// Authenticate HTTPS origin metadata, fetch peer chunks and fill missing ranges via origin.
    FetchHttps(FetchHttps),
    /// Offer one verified HTTPS object as a short-lived localhost browser download.
    BrowserDownload(browser_download::Arguments),
    /// Withdraw and stop the agent's content service, retaining owned cache files.
    Stop,
    /// Inspect explicit content service and the current route's control Relay; no network I/O.
    Status,
    /// Read finite local provider activity; no peer queries or storage acceptance claims.
    ProviderActivity,
    /// Private development-fixture correlation; bounded JSON input on stdin only.
    FixtureCorrelation,
}

#[derive(Debug, Args)]
pub(crate) struct Serve {
    /// Exact canonical signed manifest to serve; never captured browser traffic.
    #[arg(long)]
    manifest: PathBuf,
    /// Independently trusted 32-byte publisher public key in hexadecimal.
    #[arg(long, value_parser = parse_publisher_key)]
    publisher_key: VerifyingKey,
    /// Existing cache owned by the agent account, potentially holding only some chunks.
    #[arg(long)]
    cache: PathBuf,
    /// Explicit application bind address; no listener is started without this command.
    #[arg(long)]
    bind: std::net::SocketAddr,
    /// DNS hostname for this service, which must already be allowed by the signed Exit policy.
    #[arg(long)]
    advertised_hostname: String,
    /// Explicitly answer publisher/name queries for this registered public publication.
    #[arg(long)]
    name_lookup: bool,
    #[command(flatten)]
    limits: Limits,
    #[command(flatten)]
    replication: Replication,
}

#[derive(Debug, Args)]
struct Replication {
    /// Explicitly enable opportunistic uptake/re-serving in a private agent-owned cache.
    /// Creates a new cache unless --reuse-replica-cache explicitly requests reopening.
    /// Omit this option to start no background replication job.
    #[arg(long = "replica-cache", id = "replica_cache")]
    cache: Option<PathBuf>,
    /// Reopen the owned replica cache and restore unexpired storage-only registrations.
    /// Does not extend expiry, adopt other directories or automatically start a service on boot.
    #[arg(long = "reuse-replica-cache", requires = "replica_cache")]
    reuse_replica_cache: bool,
    /// Shared replica-store payload quota, at most 256 MiB (not a quota per publication).
    #[arg(long = "replica-quota-bytes", id = "replica_quota_bytes", default_value_t = 64 * 1024 * 1024, requires = "replica_cache",
          value_parser = clap::value_parser!(u64).range(1..=MAX_OBJECT_BYTES))]
    quota_bytes: u64,
    /// Shared replica-store maximum indexed chunks (1 through 65536).
    #[arg(long = "replica-max-entries", id = "replica_max_entries", default_value_t = 256, requires = "replica_cache",
          value_parser = clap::value_parser!(u32).range(1..=65_536))]
    max_entries: u32,
    /// Maximum encoded replication bytes per exchange, from 64 bytes through 1 MiB.
    #[arg(long = "replica-max-bytes", id = "replica_max_bytes", default_value_t = 1024 * 1024, requires = "replica_cache",
          value_parser = clap::value_parser!(u64).range(64..=1_048_576))]
    max_bytes: u64,
    /// Maximum accepted chunks per exchange (1 through 4).
    #[arg(long = "replica-max-chunks", id = "replica_max_chunks", default_value_t = 4, requires = "replica_cache",
          value_parser = clap::value_parser!(u32).range(1..=4))]
    max_chunks: u32,
}

impl Replication {
    fn wire_config(
        &self,
        primary_cache: &Path,
        min_free_bytes: u64,
    ) -> Result<Option<volparossa_local_control::ContentReplicationConfig>> {
        let Some(path) = &self.cache else {
            return Ok(None);
        };
        let replica_cache = absolute_path(path)?;
        if replica_cache == absolute_path(primary_cache)? {
            bail!("replica cache must differ from the primary publication cache");
        }
        Ok(Some(volparossa_local_control::ContentReplicationConfig {
            replica_cache,
            limits: Some(volparossa_local_control::ContentCacheLimits {
                quota_bytes: self.quota_bytes,
                max_entries: self.max_entries,
                min_free_bytes,
            }),
            max_bytes: self.max_bytes,
            max_chunks: self.max_chunks,
            reuse_replica_cache: self.reuse_replica_cache,
        }))
    }
}

#[derive(Debug, Args)]
pub(crate) struct Fetch {
    /// Exact signed manifest; provider discovery does not establish publisher trust.
    #[arg(long)]
    manifest: PathBuf,
    /// Independently trusted 32-byte publisher public key in hexadecimal.
    #[arg(long, value_parser = parse_publisher_key)]
    publisher_key: VerifyingKey,
    /// New agent-owned cache directory, or an existing owned cache with --reuse-cache.
    #[arg(long)]
    cache: PathBuf,
    /// Resume from verified owned chunks; only missing chunks are fetched, never directory adoption.
    #[arg(long)]
    reuse_cache: bool,
    /// New output path writable by the agent account; no existing entry is overwritten.
    #[arg(long)]
    output: PathBuf,
    #[command(flatten)]
    limits: Limits,
}

#[derive(Debug, Args)]
pub(crate) struct FetchName {
    /// Independently trusted publisher public key; provider discovery cannot establish trust.
    #[arg(long, value_parser = parse_publisher_key)]
    publisher_key: VerifyingKey,
    /// Exact publisher-local name (1 through 128 UTF-8 bytes, without control characters).
    #[arg(long, value_parser = parse_content_name)]
    name: String,
    /// Reject revisions below this floor; this does not guarantee a globally latest revision.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    min_revision: Option<u64>,
    /// New agent-owned cache directory, or an existing owned cache with --reuse-cache.
    #[arg(
        long,
        required_unless_present = "ephemeral_cache",
        conflicts_with = "ephemeral_cache"
    )]
    cache: Option<PathBuf>,
    /// Reopen verified owned chunks and preserve the cache's observed revision floor.
    #[arg(long, requires = "cache")]
    reuse_cache: bool,
    /// Use only the existing complete native cache; no route, discovery or network fetch.
    #[arg(long, requires = "reuse_cache")]
    cache_only: bool,
    /// Use bounded private agent storage only until the verified local transfer completes.
    /// Requires explicit --quota-bytes and consumer bounds within 18 MiB, at most 4096 entries.
    #[arg(long, requires_all = ["expected_content_type", "max_object_bytes"],
          conflicts_with_all = ["cache", "reuse_cache", "cache_only"])]
    ephemeral_cache: bool,
    /// New 0600 output owned by your account; its path is never sent to the agent.
    #[arg(long)]
    local_output: PathBuf,
    #[command(flatten)]
    limits: Limits,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum HttpsSourceChoice {
    Auto,
    PeersFirst,
    OriginOnly,
}

impl HttpsSourceChoice {
    const fn wire(self) -> volparossa_local_control::HttpsSourceStrategy {
        use volparossa_local_control::HttpsSourceStrategy;
        match self {
            Self::Auto => HttpsSourceStrategy::Auto,
            Self::PeersFirst => HttpsSourceStrategy::PeersFirst,
            Self::OriginOnly => HttpsSourceStrategy::OriginOnly,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct FetchHttps {
    /// Exact canonical HTTPS resource URL; credentials and fragments are rejected.
    #[arg(long, value_parser = parse_origin_url)]
    url: String,
    /// Explicit canonical metadata path on the same HTTPS origin.
    #[arg(long, value_parser = parse_metadata_path, required_unless_present_any = ["origin_digest", "checksum_path"], conflicts_with_all = ["origin_digest", "checksum_path"])]
    metadata_path: Option<String>,
    /// Use the website's authenticated Repr-Digest instead of a VOLPAROSSA descriptor.
    /// Requires a supported public binary representation; never adopts peer-origin trust.
    #[arg(long)]
    origin_digest: bool,
    /// Same-directory SHA256SUMS document fetched through the resource's authenticated origin.
    /// For anonymous public binary downloads; never a checksum received from another peer.
    #[arg(long, value_parser = parse_metadata_path, conflicts_with_all = ["origin_digest", "metadata_path"])]
    checksum_path: Option<String>,
    /// New agent-owned cache directory, or an existing owned cache with --reuse-cache.
    #[arg(long)]
    cache: PathBuf,
    /// Resume owned chunks after fresh HTTPS origin authorization; never extend cached validity.
    #[arg(long)]
    reuse_cache: bool,
    /// Source preference after fresh origin authentication; no speed or policy-bypass guarantee.
    #[arg(long, value_enum, default_value = "auto")]
    source_strategy: HttpsSourceChoice,
    /// New output path writable by the agent account; no existing entry is overwritten.
    #[arg(
        long,
        required_unless_present = "local_output",
        conflicts_with = "local_output"
    )]
    output: Option<PathBuf>,
    /// New 0600 output owned by your account; stream the freshly authorized result locally.
    /// Its path is never sent to the agent, and no reusable HTTPS proof is saved.
    #[arg(long, required_unless_present = "output", conflicts_with = "output")]
    local_output: Option<PathBuf>,
    /// Explicit public PEM trust roots (at most 128 KiB); otherwise Debian system roots.
    /// Used only for this request: no installation, interception CA, or TLS bypass.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[command(flatten)]
    limits: Limits,
}

#[derive(Debug, Args)]
pub(crate) struct Publish {
    /// Explicit regular local file (at most 256 MiB); symlinks/devices are rejected.
    #[arg(long)]
    input: PathBuf,
    /// Require these exact reviewed bytes; SHA-256 is a byte binding, not publication authority.
    #[arg(long, value_parser = parse_input_sha256)]
    expected_input_sha256: Option<[u8; 32]>,
    /// Review the site inventory and release in your controlling terminal before offline signing.
    #[arg(long, requires = "expected_publisher_key", conflicts_with_all = ["contribute", "passphrase_file"])]
    review_site: bool,
    /// New private cache directory, unless --reuse-cache opens an existing owned cache.
    #[arg(long)]
    cache: PathBuf,
    /// Reuse only a verified owned cache; quota enforcement may evict its older chunks.
    #[arg(long)]
    reuse_cache: bool,
    /// Explicitly hand this public publication to the agent's configured contribution service.
    /// Keeps your local manifest/cache; no endpoint, signing key or file ownership is transferred.
    #[arg(long, default_value_t = false)]
    contribute: bool,
    /// New canonical manifest file; existing entries are never overwritten.
    #[arg(long)]
    manifest: PathBuf,
    /// Explicit publisher-local label, not a DNS name or HTTPS authority.
    #[arg(long)]
    name: String,
    /// Publisher-defined nonzero revision; this does not provide latest-version discovery.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    revision: u64,
    /// Authenticated media type, such as application/octet-stream.
    #[arg(
        long,
        default_value = "application/octet-stream",
        default_value_if("review_site", "true", volparossa_content::site::SITE_CONTENT_TYPE)
    )]
    content_type: String,
    /// Signed lifetime in seconds (at most 31 days); reading never extends validity.
    #[arg(long, default_value_t = 86_400, value_parser = clap::value_parser!(u64).range(1..=MAX_VALIDITY_SECONDS))]
    lifetime_seconds: u64,
    /// Internal coordinator authorization bound; ordinary CLI keeps its lifetime semantics.
    #[arg(skip)]
    expires_not_after: Option<u64>,
    /// Existing encrypted identity file; defaults to the normal node identity path.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Require the unlocked identity to match this independently selected publisher key.
    #[arg(long, value_parser = parse_publisher_key)]
    expected_publisher_key: Option<VerifyingKey>,
    /// Existing strict 0600 passphrase file; otherwise prompt without echo.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
    #[command(flatten)]
    limits: Limits,
}

/// Explicit owner configuration for an offline first publication of an adapter bundle.
/// The coordinator records that manifest before separately requesting contribution.
#[cfg(feature = "compute")]
pub(crate) struct AdapterPublication {
    pub(crate) input: PathBuf,
    pub(crate) cache: PathBuf,
    pub(crate) reuse_cache: bool,
    pub(crate) manifest: PathBuf,
    pub(crate) name: String,
    pub(crate) revision: u64,
    pub(crate) lifetime_seconds: u64,
    pub(crate) expires_not_after: u64,
    pub(crate) identity: PathBuf,
    pub(crate) passphrase_file: PathBuf,
    pub(crate) limits: Limits,
}

/// Existing training callers retain their name; publication itself claims no training.
#[cfg(feature = "compute")]
pub(crate) type TrainingPublication = AdapterPublication;

/// Immutable quorum decision as inert native content; the publisher gains no policy authority.
#[cfg(feature = "compute")]
pub(crate) struct PolicyDecisionPublication {
    pub(crate) input: PathBuf,
    pub(crate) cache: PathBuf,
    pub(crate) reuse_cache: bool,
    pub(crate) manifest: PathBuf,
    pub(crate) name: String,
    pub(crate) revision: u64,
    pub(crate) expires_not_after: u64,
    pub(crate) identity: PathBuf,
    pub(crate) passphrase_file: PathBuf,
    pub(crate) limits: Limits,
}

#[cfg(feature = "compute")]
pub(crate) const POLICY_DECISION_CONTENT_TYPE: &str = "application/vnd.volparossa.object-policy.v1";

impl Publish {
    #[cfg(feature = "compute")]
    pub(crate) fn policy_decision(args: PolicyDecisionPublication) -> Self {
        Self::policy_object(args, POLICY_DECISION_CONTENT_TYPE)
    }

    #[cfg(feature = "compute")]
    pub(super) fn policy_object(
        args: PolicyDecisionPublication,
        content_type: &'static str,
    ) -> Self {
        Self {
            input: args.input,
            expected_input_sha256: None,
            review_site: false,
            cache: args.cache,
            reuse_cache: args.reuse_cache,
            contribute: false,
            manifest: args.manifest,
            name: args.name,
            revision: args.revision,
            content_type: content_type.to_owned(),
            lifetime_seconds: MAX_VALIDITY_SECONDS,
            expires_not_after: Some(args.expires_not_after),
            identity: Some(args.identity),
            expected_publisher_key: None,
            passphrase_file: Some(args.passphrase_file),
            limits: args.limits,
        }
    }
    #[cfg(feature = "compute")]
    pub(crate) fn training_bundle(args: TrainingPublication) -> Self {
        Self::adapter_bundle(args)
    }

    #[cfg(feature = "compute")]
    pub(crate) fn adapter_bundle(args: AdapterPublication) -> Self {
        Self {
            input: args.input,
            expected_input_sha256: None,
            review_site: false,
            cache: args.cache,
            reuse_cache: args.reuse_cache,
            contribute: false,
            manifest: args.manifest,
            name: args.name,
            revision: args.revision,
            content_type: volparossa_content::agent_artifact::ADAPTER_CONTENT_TYPE.to_owned(),
            lifetime_seconds: args.lifetime_seconds,
            expires_not_after: Some(args.expires_not_after),
            identity: Some(args.identity),
            expected_publisher_key: None,
            passphrase_file: Some(args.passphrase_file),
            limits: args.limits,
        }
    }

    fn expiry(&self, now: u64) -> Result<u64> {
        let relative = now
            .checked_add(self.lifetime_seconds)
            .context("content expiry overflows its timestamp")?;
        let expires = self
            .expires_not_after
            .map_or(relative, |bound| relative.min(bound));
        if expires <= now {
            bail!("content publication authorization has expired");
        }
        Ok(expires)
    }
}

#[derive(Debug, Args)]
pub(crate) struct Contribute {
    /// Original signed public manifest; never overwritten, renewed or signed again.
    #[arg(long)]
    manifest: PathBuf,
    /// Independently trusted publisher, not adopted from the supplied manifest.
    #[arg(long, value_parser = parse_publisher_key)]
    publisher_key: VerifyingKey,
    /// Existing complete cache owned by your account.
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    cache: Option<PathBuf>,
    /// Original public file to verify against the signed manifest before contribution.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Exact manifest ID from the reviewed publication receipt (64 hex characters).
    #[arg(long, value_parser = parse_input_sha256)]
    expected_manifest_id: Option<[u8; 32]>,
    #[command(flatten)]
    limits: Limits,
}

impl Contribute {
    pub(crate) fn existing(
        manifest: PathBuf,
        publisher_key: VerifyingKey,
        cache: PathBuf,
        limits: Limits,
    ) -> Self {
        Self {
            manifest,
            publisher_key,
            cache: Some(cache),
            input: None,
            expected_manifest_id: None,
            limits,
        }
    }

    pub(crate) fn expect_manifest_id(mut self, id: [u8; 32]) -> Self {
        self.expected_manifest_id = Some(id);
        self
    }
}

#[derive(Debug, Args)]
pub(crate) struct Assemble {
    /// Exact bounded canonical signed manifest, not a URL or name lookup.
    #[arg(long)]
    manifest: PathBuf,
    /// Independently trusted 32-byte Ed25519 public key as 64 hex characters.
    /// Do not obtain this trust anchor from an untrusted manifest/provider.
    #[arg(long, value_parser = parse_publisher_key)]
    publisher_key: VerifyingKey,
    /// Repeat for 1 through 16 explicitly owned local cache directories.
    #[arg(long, required = true)]
    cache: Vec<PathBuf>,
    /// New output file, exposed atomically only after complete verification.
    #[arg(long)]
    output: PathBuf,
    #[command(flatten)]
    limits: Limits,
}

#[derive(Clone, Debug, Args)]
pub(crate) struct Limits {
    /// Maximum chunk payload bytes in each cache; opening never evicts to fit.
    #[arg(long, default_value_t = MAX_OBJECT_BYTES, value_parser = clap::value_parser!(u64).range(1..))]
    quota_bytes: u64,
    /// Maximum indexed chunks per cache (1 through 65536).
    #[arg(long, default_value_t = 4096, value_parser = clap::value_parser!(u32).range(1..=65_536))]
    max_entries: u32,
    /// Free filesystem bytes to preserve before insertion; zero explicitly disables the floor.
    #[arg(long, default_value_t = 64 * 1024 * 1024)]
    min_free_bytes: u64,
}

impl Limits {
    pub(crate) fn configuration(&self) -> serde_json::Value {
        serde_json::json!({"quota_bytes":self.quota_bytes,"max_entries":self.max_entries,
                          "min_free_bytes":self.min_free_bytes})
    }

    pub(crate) fn cache_limits(&self) -> Result<CacheLimits> {
        Ok(CacheLimits {
            max_bytes: self.quota_bytes,
            max_entries: usize::try_from(self.max_entries)
                .context("cache entry count exceeds this platform")?,
            min_free_bytes: self.min_free_bytes,
        })
    }
}

pub(crate) async fn run(command: Command, socket: &Path) -> Result<()> {
    use volparossa_local_control::{
        ContentFetchRequest, ContentServeRequest, Empty, control_request::Operation,
    };
    let report = match command {
        #[cfg(feature = "compute")]
        Command::Agent(args) => return agent_artifact::run(args, socket).await,
        Command::Site(args) => return site::run(args, socket).await,
        Command::BrowserDownload(args) => return browser_download::run(args, socket).await,
        Command::Mailbox(args) => return mailbox::run(args, socket).await,
        Command::Custody(args) => return custody::run(args, socket).await,
        Command::Retain(args) => return Box::pin(retain::run(&args, socket)).await,
        Command::Publish(args) => publish_command(&args, socket).await?,
        Command::Contribute(args) => contribute_existing(&args, socket).await?,
        Command::RecipientKey(args) => private_message::recipient_key(&args)?,
        Command::PublishMessage(args) => private_message::publish_message(&args)?,
        Command::OpenMessage(args) => private_message::open_message(&args)?,
        Command::Import(args) => handoff::run(&args, socket, handoff::Direction::Import).await?,
        Command::Export(args) => handoff::run(&args, socket, handoff::Direction::Export).await?,
        Command::Assemble(args) => assemble(&args)?,
        Command::Serve(args) => {
            let replication = args
                .replication
                .wire_config(&args.cache, args.limits.min_free_bytes)?;
            let operation = Operation::ContentServe(ContentServeRequest {
                manifest: verified_manifest_bytes(&args.manifest, &args.publisher_key)?,
                publisher_key: args.publisher_key.to_bytes().to_vec(),
                cache: absolute_path(&args.cache)?,
                bind_address: args.bind.to_string(),
                advertised_hostname: args.advertised_hostname,
                limits: Some(args.limits.wire_limits()),
                replication,
                name_lookup: args.name_lookup,
            });
            return super::print_response(super::control::request(socket, operation).await?);
        }
        Command::Fetch(args) => {
            let operation = Operation::ContentFetch(ContentFetchRequest {
                manifest: verified_manifest_bytes(&args.manifest, &args.publisher_key)?,
                publisher_key: args.publisher_key.to_bytes().to_vec(),
                cache: absolute_path(&args.cache)?,
                output: absolute_path(&args.output)?,
                limits: Some(args.limits.wire_limits()),
                reuse_cache: args.reuse_cache,
            });
            return super::print_response(super::control::request(socket, operation).await?);
        }
        Command::FetchName(args) => return named_download::run(&args, socket).await,
        Command::FilterSnapshot(args) => filter_snapshot::run(&args, socket).await?,
        Command::FilterServe(args) => return filter_serve::run(&args, socket).await,
        Command::FetchHttps(args) => {
            if let Some(output) = &args.local_output {
                return https_download::run(&args, socket, output).await;
            }
            let operation = Operation::ContentFetchHttps(https_fetch_request(&args)?);
            return super::print_response(super::control::request(socket, operation).await?);
        }
        Command::Stop => {
            return super::print_response(
                super::control::request(socket, Operation::ContentStop(Empty {})).await?,
            );
        }
        Command::Status => {
            return super::print_response(
                super::control::request(socket, Operation::ContentStatus(Empty {})).await?,
            );
        }
        Command::ProviderActivity => return provider_activity::run(socket).await,
        Command::FixtureCorrelation => return fixture_correlation::run(socket).await,
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

pub(crate) fn parse_content_name(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err("expected 1 through 128 UTF-8 bytes without control characters".into());
    }
    Ok(value.to_owned())
}

fn parse_origin_url(value: &str) -> Result<String, String> {
    volparossa_content::origin_https::OriginRequest::new(value, "/")
        .map_err(|_| "expected a canonical HTTPS URL without credentials or fragment".to_owned())?;
    Ok(value.to_owned())
}

fn parse_metadata_path(value: &str) -> Result<String, String> {
    volparossa_content::origin_https::OriginRequest::new("https://metadata.invalid/", value)
        .map_err(|_| "expected an exact canonical same-origin metadata path".to_owned())?;
    Ok(value.to_owned())
}

fn https_fetch_request(
    args: &FetchHttps,
) -> Result<volparossa_local_control::HttpsContentFetchRequest> {
    const MAX_CA_BYTES: u64 = 128 * 1024;
    match (
        args.origin_digest,
        args.metadata_path.as_deref(),
        args.checksum_path.as_deref(),
    ) {
        (true, None, None) => volparossa_content::origin_https::OriginRequest::resource(&args.url),
        (false, Some(path), None) => {
            volparossa_content::origin_https::OriginRequest::new(&args.url, path)
        }
        (false, None, Some(path)) => {
            let request = volparossa_content::origin_https::OriginRequest::resource(&args.url)?;
            request.validate_checksum_path(path)?;
            Ok(request)
        }
        _ => bail!("select exactly one of --metadata-path, --origin-digest and --checksum-path"),
    }
    .context("invalid canonical HTTPS resource or same-origin metadata path")?;
    let mut ca_certificates_pem = Vec::new();
    if let Some(path) = args.ca_file.as_deref() {
        open_regular(path, MAX_CA_BYTES)?
            .take(MAX_CA_BYTES + 1)
            .read_to_end(&mut ca_certificates_pem)?;
        if ca_certificates_pem.is_empty() || ca_certificates_pem.len() > 128 * 1024 {
            bail!("explicit CA file must contain 1 through 131072 bytes of public PEM roots");
        }
        validate_public_ca_pem(&ca_certificates_pem)?;
    }
    Ok(volparossa_local_control::HttpsContentFetchRequest {
        resource_url: args.url.clone(),
        metadata_path: args.metadata_path.clone().unwrap_or_default(),
        cache: absolute_path(&args.cache)?,
        output: args
            .output
            .as_deref()
            .map(absolute_path)
            .transpose()?
            .unwrap_or_default(),
        limits: Some(args.limits.wire_limits()),
        ca_certificates_pem,
        reuse_cache: args.reuse_cache,
        source_strategy: args.source_strategy.wire() as i32,
        origin_digest: args.origin_digest,
        checksum_path: args.checksum_path.clone().unwrap_or_default(),
    })
}

fn validate_public_ca_pem(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes).context("public CA PEM must be UTF-8")?;
    let mut found_certificate = false;
    for line in text.lines().map(str::trim) {
        if line.contains("-----BEGIN") || line.contains("-----END") {
            match line {
                "-----BEGIN CERTIFICATE-----" => found_certificate = true,
                "-----END CERTIFICATE-----" => {}
                _ => bail!("CA file may contain only public CERTIFICATE PEM blocks"),
            }
        }
    }
    if !found_certificate {
        bail!("CA file contains no public CERTIFICATE PEM block");
    }
    // The agent independently parses certificate DER and checks TLS trust; this is only a
    // bounded local-file preflight so an accidentally selected private-key PEM is not sent.
    Ok(())
}

impl Limits {
    fn wire_limits(&self) -> volparossa_local_control::ContentCacheLimits {
        volparossa_local_control::ContentCacheLimits {
            quota_bytes: self.quota_bytes,
            max_entries: self.max_entries,
            min_free_bytes: self.min_free_bytes,
        }
    }
}

fn absolute_path(path: &Path) -> Result<String> {
    std::path::absolute(path)?
        .into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("content path must be UTF-8"))
}

fn verified_manifest_bytes(path: &Path, publisher: &VerifyingKey) -> Result<Vec<u8>> {
    let bytes = read_manifest_bytes(path)?;
    SignedManifest::decode(&bytes)?.verify(publisher, now_seconds()?)?;
    Ok(bytes)
}

fn read_manifest_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path, MAX_MANIFEST_BYTES as u64)?
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[derive(Debug)]
struct Published {
    report: serde_json::Value,
    signed: SignedManifest,
    verified: volparossa_content::VerifiedManifest,
}

pub(crate) async fn publish_command(args: &Publish, socket: &Path) -> Result<serde_json::Value> {
    // This synchronous stage releases the signing key and source store before any IPC.
    let mut published = publish(args)?;
    if args.contribute {
        let receipt = handoff::contribute(
            &published.signed, &published.verified, handoff::Source::Cache(&args.cache), args.limits.cache_limits()?, socket,
        )
        .await
        .context("network contribution was not confirmed; local publication retained in the requested manifest and cache; no permissions or ownership were changed")?;
        published.report["operation"] = "content_publish".into();
        published.report["network_publication"] = true.into();
        published.report["serving"] = receipt.serving.into();
        published.report["publications"] = receipt.publications.into();
        published.report["manifest_id"] = hex::encode(published.verified.manifest_id()).into();
        published.report["private_keys_transferred"] = false.into();
        published.report["ownership_changed"] = false.into();
        published.report["origin_authenticated"] = false.into();
    }
    Ok(published.report)
}

pub(crate) async fn contribute_existing(
    args: &Contribute,
    socket: &Path,
) -> Result<serde_json::Value> {
    let bytes = read_manifest_bytes(&args.manifest)?;
    let signed = SignedManifest::decode(&bytes)?;
    let verified = signed.verify(&args.publisher_key, now_seconds()?)?;
    if args
        .expected_manifest_id
        .is_some_and(|expected| &expected != verified.manifest_id())
    {
        bail!("content contribution differs from the pinned manifest identity");
    }
    let source = match (args.cache.as_deref(), args.input.as_deref()) {
        (Some(cache), None) => handoff::Source::Cache(cache),
        (None, Some(input)) => handoff::Source::File(input),
        _ => bail!("select exactly one source with --cache or --input"),
    };
    let receipt = handoff::contribute(
        &signed, &verified, source, args.limits.cache_limits()?, socket,
    ).await.context("existing public contribution was not confirmed; original manifest and source retained for retry")?;
    let mut report = serde_json::json!({
        "operation":"content_contribute","network_publication":true,
        "manifest":args.manifest,"manifest_id":hex::encode(verified.manifest_id()),
        "publisher_key_hex":hex::encode(verified.publisher()),"cache":args.cache,
        "name":verified.metadata().name,"revision":verified.metadata().revision,
        "content_type":verified.metadata().content_type,
        "bytes":verified.length(),"chunks":verified.chunks().len(),
        "expires_unix_seconds":verified.validity().expires,
        "serving":receipt.serving,"publications":receipt.publications,
        "original_signature_reused":true,"private_keys_transferred":false,
        "ownership_changed":false,"origin_authenticated":false
    });
    if let Some(input) = &args.input {
        report["input"] = serde_json::json!(input);
    }
    Ok(report)
}

fn publish(args: &Publish) -> Result<Published> {
    if args.contribute
        && args.content_type == volparossa_content::private_message::PRIVATE_MESSAGE_CONTENT_TYPE
    {
        bail!("--contribute accepts only native public content, never private messages");
    }
    ensure_new_output(&args.manifest)?;
    let input = open_regular(&args.input, MAX_OBJECT_BYTES)?;
    let length = input.metadata()?.len();
    let (mut input, now, expires) = if args.review_site {
        site::review::prepare(args, input, length)?
    } else {
        let input = reviewed_input::Input::new(input, length, args.expected_input_sha256)?;
        let now = now_seconds()?;
        (input, now, args.expiry(now)?)
    };
    let signer = unlock_signer(args.identity.as_deref(), args.passphrase_file.as_deref())?;
    if args
        .expected_publisher_key
        .is_some_and(|expected| expected != signer.verifying_key())
    {
        bail!("content publisher does not match the expected publisher key");
    }
    if args.review_site && now_seconds()? >= expires {
        bail!("site signing authorization expired during identity unlock");
    }
    let expected_public = signer.verifying_key().to_bytes();
    let mut manifest_output = tempfile::NamedTempFile::new_in(output_parent(&args.manifest))?;
    let limits = args.limits.cache_limits()?;
    let mut cache = if args.reuse_cache {
        ChunkStore::open(&args.cache, limits)
    } else {
        ChunkStore::create(&args.cache, limits)
    }
    .context("cannot create/open the explicitly selected owned content cache")?;
    let manifest = volparossa_content::publish(
        &mut input,
        Publication {
            metadata: Metadata {
                name: args.name.clone(),
                revision: args.revision,
                content_type: args.content_type.clone(),
            },
            length,
            validity: Validity {
                created: now,
                expires,
            },
        },
        &signer,
        &mut cache,
    )?;
    let publisher = signer.verifying_key();
    drop(signer);
    manifest_output.write_all(&manifest.encode())?;
    manifest_output.as_file().sync_all()?;
    let verification_time = if args.review_site {
        now_seconds()?
    } else {
        now
    };
    let verified = manifest.verify(&publisher, verification_time)?;
    manifest_output
        .persist_noclobber(&args.manifest)
        .map_err(|error| error.error)
        .context("cannot publish new manifest without overwriting an existing entry")?;
    let mut report = serde_json::json!({
        "operation": "offline_content_publish",
        "network_publication": false,
        "manifest": args.manifest,
        "cache": args.cache,
        "publisher_key_hex": hex::encode(expected_public),
        "manifest_id": hex::encode(verified.manifest_id()),
        "name": verified.metadata().name,
        "revision": verified.metadata().revision,
        "content_type": verified.metadata().content_type,
        "bytes": verified.length(),
        "chunks": verified.chunks().len(),
        "expires_unix_seconds": expires,
    });
    if args.review_site {
        report["terminal_reviewed_bundle_sha256"] =
            serde_json::json!(hex::encode(verified.object_sha256()));
    }
    Ok(Published {
        report,
        signed: manifest,
        verified,
    })
}

pub(crate) fn unlock_signer(
    identity_path: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<SigningKey> {
    let identity_path = identity_path.map_or_else(super::default_identity_path, Path::to_path_buf);
    // Keep secret-input failures out of the public metadata/report error channel. In particular,
    // do not forward private passphrase-file paths or arbitrary underlying reader diagnostics.
    // Only the successful secret value crosses this boundary, into the identity unlock below.
    let Ok(passphrase) = super::secret::read_passphrase(passphrase_file, false) else {
        bail!("cannot read content identity passphrase");
    };
    let identity = IdentityStore::new(identity_path)
        .load(&passphrase)
        .context("cannot unlock existing node identity; content commands never create one")?;
    drop(passphrase);
    let expected_public = identity.ed25519_public_key_bytes()?;
    // libp2p-identity 0.2.14 documents this exact 64-byte encoding as dalek's
    // keypair format. Consume the unlocked keypair, keep the only encoded
    // intermediate zeroizing and in memory, and never call secret(). Both
    // keypair wrappers use dalek SigningKey with its zeroize-on-drop feature.
    let keypair = identity.into_keypair().try_into_ed25519()?;
    let encoded = Zeroizing::new(keypair.to_bytes());
    let signer = SigningKey::from_keypair_bytes(&encoded)
        .context("existing publisher keypair has invalid Ed25519 encoding")?;
    drop(encoded);
    drop(keypair);
    if signer.verifying_key().to_bytes() != expected_public {
        bail!("publisher public key changed during signing-key conversion");
    }
    Ok(signer)
}

fn assemble(args: &Assemble) -> Result<serde_json::Value> {
    if args.cache.is_empty() || args.cache.len() > MAX_SOURCES {
        bail!("content assemble requires 1 through {MAX_SOURCES} explicit cache paths");
    }
    ensure_new_output(&args.output)?;
    let input = open_regular(&args.manifest, MAX_MANIFEST_BYTES as u64)?;
    let mut encoded = Vec::new();
    input
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut encoded)?;
    let now = now_seconds()?;
    let manifest = SignedManifest::decode(&encoded)?.verify(&args.publisher_key, now)?;
    let limits = args.limits.cache_limits()?;
    let mut caches = args
        .cache
        .iter()
        .map(|path| ChunkStore::open(path, limits))
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = volparossa_content::reassemble_to_file(
        &manifest,
        &mut caches.iter_mut().collect::<Vec<_>>(),
        now,
        &args.output,
    )?;
    Ok(serde_json::json!({
        "operation": "offline_content_assemble",
        "network_retrieval": false,
        "output": args.output,
        "publisher_key_hex": hex::encode(manifest.publisher()),
        "bytes": bytes,
        "chunks": manifest.chunks().len(),
    }))
}

pub(crate) fn parse_publisher_key(value: &str) -> Result<VerifyingKey, String> {
    let mut bytes = [0; 32];
    if value.len() != 64 {
        return Err("publisher key must be exactly 64 hexadecimal characters".to_owned());
    }
    hex::decode_to_slice(value, &mut bytes).map_err(|error| error.to_string())?;
    VerifyingKey::from_bytes(&bytes).map_err(|error| error.to_string())
}

fn parse_input_sha256(value: &str) -> Result<[u8; 32], String> {
    let mut digest = [0; 32];
    if value.len() != 64 {
        return Err("input SHA-256 must be exactly 64 hexadecimal characters".into());
    }
    hex::decode_to_slice(value, &mut digest).map_err(|_| "invalid input SHA-256".to_owned())?;
    Ok(digest)
}

fn now_seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn open_regular(path: &Path, maximum: u64) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("cannot open local file {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum {
        bail!("input must be a bounded regular file (maximum {maximum} bytes)");
    }
    Ok(file)
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn ensure_new_output(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => bail!(
            "output already exists; nothing will be overwritten: {}",
            path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unlock_signer_redacts_passphrase_input_errors() {
        let directory = tempfile::tempdir().expect("private test directory");
        let passphrase_path = directory.path().join("private-passphrase-filename");
        let Err(error) = unlock_signer(None, Some(&passphrase_path)) else {
            panic!("missing passphrase file must fail closed");
        };
        assert_eq!(
            format!("{error:#}"),
            "cannot read content identity passphrase"
        );
        assert!(!format!("{error:?}").contains("private-passphrase-filename"));
    }

    use super::*;
    use clap::Parser as _;
    use std::os::unix::fs::PermissionsExt as _;
    use volparossa_content::CHUNK_BYTES;
    use volparossa_identity::Passphrase;

    fn limits() -> Limits {
        Limits {
            quota_bytes: 1024 * 1024,
            max_entries: 16,
            min_free_bytes: 0,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One CLI fixture covers opt-in, inherited defaults and bounds.
    fn content_replication_requires_an_explicit_distinct_cache_and_bounded_options() {
        let key = hex::encode(
            SigningKey::generate(&mut rand_core::OsRng)
                .verifying_key()
                .to_bytes(),
        );
        let base = [
            "volparossa",
            "content",
            "serve",
            "--manifest",
            "exact.pb",
            "--publisher-key",
            &key,
            "--cache",
            "primary",
            "--bind",
            "127.0.0.1:18080",
            "--advertised-hostname",
            "provider.example",
        ];
        let parse = |extra: &[&str]| {
            let parsed =
                crate::Cli::try_parse_from(base.iter().copied().chain(extra.iter().copied()))?;
            let crate::CliCommand::Content { command } = parsed.command else {
                panic!("content command expected");
            };
            let Command::Serve(serve) = *command else {
                panic!("serve expected")
            };
            Ok::<_, clap::Error>(serve)
        };
        let inert = parse(&[]).expect("existing serve command remains inert");
        assert!(!inert.name_lookup);
        assert!(parse(&["--name-lookup"]).unwrap().name_lookup);
        assert!(
            inert
                .replication
                .wire_config(&inert.cache, inert.limits.min_free_bytes)
                .unwrap()
                .is_none()
        );
        let enabled = parse(&["--replica-cache", "new-replicas"]).expect("explicit opt-in");
        let configuration = enabled
            .replication
            .wire_config(&enabled.cache, enabled.limits.min_free_bytes)
            .unwrap()
            .expect("replication requested");
        assert_eq!(
            configuration.replica_cache,
            absolute_path(Path::new("new-replicas")).unwrap()
        );
        assert_eq!(
            (configuration.max_bytes, configuration.max_chunks),
            (1024 * 1024, 4)
        );
        assert!(!configuration.reuse_replica_cache);
        assert!(parse(&["--reuse-replica-cache"]).is_err());
        let resumed = parse(&[
            "--replica-cache",
            "existing-replicas",
            "--reuse-replica-cache",
        ])
        .expect("explicit owned replica cache reopen");
        assert!(
            resumed
                .replication
                .wire_config(&resumed.cache, 0)
                .unwrap()
                .unwrap()
                .reuse_replica_cache
        );
        assert_eq!(
            configuration.limits.unwrap(),
            volparossa_local_control::ContentCacheLimits {
                quota_bytes: 64 * 1024 * 1024,
                max_entries: 256,
                min_free_bytes: 64 * 1024 * 1024,
            }
        );
        let same = parse(&["--replica-cache", "primary"]).expect("path checked before dispatch");
        assert!(same.replication.wire_config(&same.cache, 0).is_err());
        let floor = parse(&[
            "--replica-cache",
            "new-replicas",
            "--min-free-bytes",
            "1234",
        ])
        .expect("explicit inherited free-space floor");
        assert_eq!(
            floor
                .replication
                .wire_config(&floor.cache, floor.limits.min_free_bytes)
                .unwrap()
                .unwrap()
                .limits
                .unwrap()
                .min_free_bytes,
            1234
        );
        for (name, invalid) in [
            ("--replica-quota-bytes", "268435457"),
            ("--replica-max-entries", "65537"),
            ("--replica-max-bytes", "1048577"),
            ("--replica-max-chunks", "5"),
            ("--replica-max-bytes", "0"),
            ("--replica-max-bytes", "63"),
            ("--replica-max-chunks", "0"),
        ] {
            assert!(
                parse(&["--replica-cache", "new-replicas", name, invalid]).is_err(),
                "{name}"
            );
        }
        for option in [
            "--replica-quota-bytes",
            "--replica-max-entries",
            "--replica-max-bytes",
            "--replica-max-chunks",
        ] {
            assert!(
                parse(&[option, "1"]).is_err(),
                "limits alone must not silently enable replication"
            );
        }
    }

    #[test]
    fn content_name_cli_requires_explicit_trust_name_and_local_output() {
        let key = hex::encode(
            SigningKey::generate(&mut rand_core::OsRng)
                .verifying_key()
                .to_bytes(),
        );
        let base = [
            "volparossa",
            "content",
            "fetch-name",
            "--publisher-key",
            &key,
            "--name",
            "notes.résumé",
            "--cache",
            "agent-cache",
            "--local-output",
            "user.bin",
        ];
        let parsed = crate::Cli::try_parse_from(base).unwrap();
        let crate::CliCommand::Content { command } = parsed.command else {
            panic!("content command expected");
        };
        let Command::FetchName(args) = *command else {
            panic!("named fetch expected");
        };
        assert_eq!(args.query.name, "notes.résumé");
        assert_eq!(args.query.min_revision, None);
        assert!(!args.query.reuse_cache);
        assert!(!args.query.cache_only);
        assert!(crate::Cli::try_parse_from(base.into_iter().chain(["--cache-only"])).is_err());
        let parsed =
            crate::Cli::try_parse_from(base.into_iter().chain(["--cache-only", "--reuse-cache"]))
                .unwrap();
        let crate::CliCommand::Content { command } = parsed.command else {
            panic!("content command expected");
        };
        let Command::FetchName(args) = *command else {
            panic!("named fetch expected");
        };
        assert!(args.query.cache_only && args.query.reuse_cache);
        assert!(crate::Cli::try_parse_from(&base[..base.len() - 2]).is_err());
        assert!(
            crate::Cli::try_parse_from(base.into_iter().chain(["--min-revision", "0"])).is_err()
        );
        assert!(
            crate::Cli::try_parse_from(base.into_iter().chain(["--manifest", "peer.pb"])).is_err()
        );
        assert!(parse_content_name("name\nother").is_err());
        assert!(parse_content_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn https_fetch_cli_parses_canonical_origin_without_a_publisher_key() {
        let args = [
            "volparossa",
            "content",
            "fetch-https",
            "--url",
            "https://origin.example/object.bin",
            "--metadata-path",
            "/.well-known/volparossa/object",
            "--cache",
            "new-cache",
            "--output",
            "new.bin",
        ];
        assert!(crate::Cli::try_parse_from(args).is_ok());
        let mut local = args;
        local[9] = "--local-output";
        assert!(crate::Cli::try_parse_from(local).is_ok());
        assert!(crate::Cli::try_parse_from(&args[..9]).is_err());
        let mut conflicting = args.to_vec();
        conflicting.extend(["--local-output", "caller.bin"]);
        assert!(crate::Cli::try_parse_from(conflicting).is_err());
        let mut explicit_ca = args.to_vec();
        explicit_ca.extend(["--ca-file", "explicit-public-roots.pem"]);
        assert!(crate::Cli::try_parse_from(explicit_ca).is_ok());
        for url in [
            "http://origin.example/object.bin",
            "https://user:pass@origin.example/object.bin",
            "https://origin.example/object.bin#fragment",
            "https://127.0.0.1/object.bin",
            "https://ORIGIN.example/object.bin",
            "https://origin.example/a/../object.bin",
        ] {
            let mut invalid = args;
            invalid[4] = url;
            assert!(crate::Cli::try_parse_from(invalid).is_err(), "{url}");
        }
        for metadata in [
            "//elsewhere.example/metadata",
            "/a/../metadata",
            "/metadata#fragment",
            "/metadata\r\n",
        ] {
            let mut invalid = args;
            invalid[6] = metadata;
            assert!(crate::Cli::try_parse_from(invalid).is_err());
        }
        let mut independent_key = args.to_vec();
        independent_key.extend(["--publisher-key", "not-origin-authority"]);
        assert!(crate::Cli::try_parse_from(independent_key).is_err());
    }

    #[test]
    fn content_resume_cli_is_explicit_for_native_and_https_fetch() {
        let key = hex::encode(
            SigningKey::generate(&mut rand_core::OsRng)
                .verifying_key()
                .to_bytes(),
        );
        for reuse in [false, true] {
            for kind in ["fetch", "fetch-https"] {
                let mut arguments = vec![
                    "volparossa",
                    "content",
                    kind,
                    "--cache",
                    "cache",
                    "--output",
                    "new.bin",
                ];
                if kind == "fetch" {
                    arguments.extend(["--manifest", "exact.pb", "--publisher-key", &key]);
                } else {
                    arguments.extend([
                        "--url",
                        "https://origin.example/object",
                        "--metadata-path",
                        "/metadata",
                    ]);
                }
                if reuse {
                    arguments.push("--reuse-cache");
                }
                let crate::CliCommand::Content { command } = crate::Cli::try_parse_from(arguments)
                    .expect("explicit fetch command")
                    .command
                else {
                    panic!("content command");
                };
                match *command {
                    Command::Fetch(args) => assert_eq!(args.reuse_cache, reuse),
                    Command::FetchHttps(args) => {
                        assert_eq!(args.reuse_cache, reuse);
                        assert_eq!(
                            https_fetch_request(&args)
                                .expect("typed HTTPS request")
                                .reuse_cache,
                            reuse
                        );
                    }
                    _ => panic!("fetch command"),
                }
            }
        }
    }

    #[test]
    fn origin_digest_cli_requires_one_authority_mode_for_fetch_and_browser() {
        for command in ["fetch-https", "browser-download"] {
            let mut base = vec![
                "volparossa",
                "content",
                command,
                "--url",
                "https://origin.example/object.bin",
                "--cache",
                "/agent/cache",
            ];
            if command == "fetch-https" {
                base.extend(["--local-output", "/user/output"]);
            }
            assert!(crate::Cli::try_parse_from(base.clone()).is_err());
            assert!(
                crate::Cli::try_parse_from(base.iter().copied().chain([
                    "--origin-digest",
                    "--metadata-path",
                    "/metadata"
                ]))
                .is_err()
            );
            for origin_digest in [false, true] {
                let mut arguments = base.clone();
                if origin_digest {
                    arguments.push("--origin-digest");
                } else {
                    arguments.extend(["--metadata-path", "/metadata"]);
                }
                let crate::CliCommand::Content { command } =
                    crate::Cli::try_parse_from(arguments).unwrap().command
                else {
                    panic!("content");
                };
                let args = match *command {
                    Command::FetchHttps(args) => args,
                    Command::BrowserDownload(args) => args.into_fetch(),
                    _ => panic!("HTTPS command"),
                };
                let request = https_fetch_request(&args).unwrap();
                assert_eq!(request.origin_digest, origin_digest);
                assert_eq!(
                    request.metadata_path,
                    if origin_digest { "" } else { "/metadata" }
                );
                assert!(request.output.is_empty());
                assert!(request.ca_certificates_pem.is_empty());
            }
        }
    }

    #[test]
    fn https_checksum_cli_selects_explicit_same_directory_authority_for_both_consumers() {
        for command in ["fetch-https", "browser-download"] {
            let mut base = vec![
                "volparossa",
                "content",
                command,
                "--url",
                "https://origin.example/releases/object.bin",
                "--cache",
                "/agent/cache",
            ];
            if command == "fetch-https" {
                base.extend(["--local-output", "/user/output"]);
            }
            for extra in [
                vec!["--checksum-path", "/releases/SHA256SUMS"],
                vec!["--checksum-path", "/different/SHA256SUMS"],
            ] {
                let crate::CliCommand::Content { command } =
                    crate::Cli::try_parse_from(base.iter().copied().chain(extra.iter().copied()))
                        .unwrap()
                        .command
                else {
                    panic!("content");
                };
                let args = match *command {
                    Command::FetchHttps(args) => args,
                    Command::BrowserDownload(args) => args.into_fetch(),
                    _ => panic!("HTTPS command"),
                };
                let request = https_fetch_request(&args);
                if extra[1] == "/releases/SHA256SUMS" {
                    let request = request.unwrap();
                    assert_eq!(request.checksum_path, extra[1]);
                    assert!(!request.origin_digest);
                    assert!(request.metadata_path.is_empty());
                } else {
                    assert!(request.is_err());
                }
            }
            for other_mode in [
                vec!["--origin-digest"],
                vec!["--metadata-path", "/metadata"],
            ] {
                assert!(
                    crate::Cli::try_parse_from(
                        base.iter()
                            .copied()
                            .chain(["--checksum-path", "/releases/SHA256SUMS"])
                            .chain(other_mode)
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn https_source_strategy_cli_maps_explicit_choices_and_defaults_to_auto() {
        use volparossa_local_control::HttpsSourceStrategy;
        let base = [
            "volparossa",
            "content",
            "fetch-https",
            "--url",
            "https://origin.example/object.bin",
            "--metadata-path",
            "/metadata",
            "--cache",
            "/agent/cache",
            "--local-output",
            "/user/output",
        ];
        for (choice, expected) in [
            (None, HttpsSourceStrategy::Auto),
            (Some("auto"), HttpsSourceStrategy::Auto),
            (Some("peers-first"), HttpsSourceStrategy::PeersFirst),
            (Some("origin-only"), HttpsSourceStrategy::OriginOnly),
        ] {
            let mut arguments = base.to_vec();
            if let Some(value) = choice {
                arguments.extend(["--source-strategy", value]);
            }
            let crate::CliCommand::Content { command } =
                crate::Cli::try_parse_from(arguments).unwrap().command
            else {
                panic!("content command");
            };
            let Command::FetchHttps(args) = *command else {
                panic!("HTTPS command");
            };
            let request = https_fetch_request(&args).unwrap();
            assert_eq!(request.source_strategy, expected as i32);
            assert!(request.output.is_empty());
            assert!(request.ca_certificates_pem.is_empty());
        }
        for unknown in ["fastest", "peer-only", "3"] {
            assert!(
                crate::Cli::try_parse_from(base.into_iter().chain(["--source-strategy", unknown]))
                    .is_err()
            );
        }
    }

    #[test]
    fn https_fetch_request_uses_explicit_bounded_regular_ca_file_without_creating_outputs() {
        let directory = tempfile::tempdir().expect("private fixture directory");
        let root = directory.path();
        let mut args = FetchHttps {
            reuse_cache: false,
            origin_digest: false,
            checksum_path: None,
            source_strategy: HttpsSourceChoice::Auto,
            url: "https://origin.example/object.bin".into(),
            metadata_path: Some("/metadata".into()),
            cache: root.join("new-cache"),
            output: Some(root.join("new.bin")),
            local_output: None,
            ca_file: None,
            limits: limits(),
        };
        let default = https_fetch_request(&args).expect("Debian system roots selection");
        assert!(default.ca_certificates_pem.is_empty());
        assert_eq!(default.resource_url, args.url);
        assert_eq!(Some(default.metadata_path), args.metadata_path);
        assert!(!args.cache.exists() && !args.output.as_ref().unwrap().exists());
        let pem = b"-----BEGIN CERTIFICATE-----\nZmFrZSBwdWJsaWMgdGVzdCBjZXJ0\n-----END CERTIFICATE-----\n";
        let path = root.join("roots.pem");
        fs::write(&path, pem).expect("public parser fixture only, not a TLS test");
        args.ca_file = Some(path.clone());
        assert_eq!(
            https_fetch_request(&args)
                .expect("bounded PEM")
                .ca_certificates_pem,
            pem
        );
        fs::write(&path, []).expect("empty explicit roots");
        assert!(https_fetch_request(&args).is_err());
        fs::write(
            &path,
            b"-----BEGIN PRIVATE KEY-----\nfixture-only\n-----END PRIVATE KEY-----\n",
        )
        .expect("non-secret invalid PEM fixture");
        assert!(https_fetch_request(&args).is_err());
        fs::write(&path, vec![0; 128 * 1024 + 1]).expect("oversized explicit roots");
        assert!(https_fetch_request(&args).is_err());
        let symlink = root.join("linked.pem");
        std::os::unix::fs::symlink(&path, &symlink).expect("fixture symlink");
        args.ca_file = Some(symlink);
        assert!(https_fetch_request(&args).is_err());
        args.ca_file = Some(root.into());
        assert!(https_fetch_request(&args).is_err());
        assert!(!args.cache.exists() && !args.output.as_ref().unwrap().exists());
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One fixture lifecycle includes its negative/no-clobber checks.
    fn offline_content_roundtrip_two_partial_caches_reuse_and_rejections() {
        let directory = tempfile::tempdir().expect("private fixture directory");
        let root = directory.path();
        let identity_path = root.join("identity.key");
        let password_file = root.join("passphrase");
        let password = b"explicit offline CLI fixture only";
        fs::write(&password_file, password).expect("fixture password");
        fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600)).expect("private");
        let identity = IdentityStore::new(&identity_path)
            .create(&Passphrase::new(password).expect("fixture passphrase"))
            .expect("existing fixture identity");
        let public = VerifyingKey::from_bytes(&identity.ed25519_public_key_bytes().expect("key"))
            .expect("verification key");
        let encrypted_identity = fs::read(&identity_path).expect("encrypted identity");
        let mut bytes = vec![7; CHUNK_BYTES];
        bytes.extend_from_slice(&[9; 37]);
        let mut publish_args = Publish {
            input: root.join("input.bin"),
            expected_input_sha256: None,
            review_site: false,
            cache: root.join("publisher-cache"),
            reuse_cache: false,
            contribute: false,
            manifest: root.join("manifest.pb"),
            name: "offline fixture".into(),
            revision: 1,
            content_type: "application/octet-stream".into(),
            lifetime_seconds: 300,
            expires_not_after: None,
            identity: Some(identity_path.clone()),
            expected_publisher_key: None,
            passphrase_file: Some(password_file),
            limits: limits(),
        };
        fs::write(&publish_args.input, &bytes).expect("fixture content");
        let report = publish(&publish_args).expect("offline publication").report;
        assert_eq!(report["network_publication"], false);
        assert_eq!(report["publisher_key_hex"], hex::encode(public.to_bytes()));
        let manifest_bytes = fs::read(&publish_args.manifest).expect("manifest");
        let manifest = SignedManifest::decode(&manifest_bytes)
            .expect("decode")
            .verify(&public, now_seconds().expect("clock"))
            .expect("identity signed");
        let cache_limits = limits().cache_limits().expect("limits");
        let first_path = root.join("first-cache");
        let second_path = root.join("second-cache");
        {
            let mut publisher =
                ChunkStore::open(&publish_args.cache, cache_limits).expect("reopen");
            let mut first = ChunkStore::create(&first_path, cache_limits).expect("first");
            let mut second = ChunkStore::create(&second_path, cache_limits).expect("second");
            first
                .put(
                    &publisher
                        .get(manifest.chunks()[0].id())
                        .expect("read")
                        .expect("chunk"),
                )
                .expect("first partial replica");
            second
                .put(
                    &publisher
                        .get(manifest.chunks()[1].id())
                        .expect("read")
                        .expect("chunk"),
                )
                .expect("second partial replica");
        }
        // Only this test's original input is removed; neither cache holds the whole object.
        fs::remove_file(&publish_args.input).expect("remove fixture original");
        let mut assemble_args = Assemble {
            manifest: publish_args.manifest.clone(),
            publisher_key: public,
            cache: vec![first_path, second_path],
            output: root.join("assembled.bin"),
            limits: limits(),
        };
        let result = assemble(&assemble_args).expect("two partial caches reconstruct");
        assert_eq!(result["bytes"], bytes.len());
        assert_eq!(fs::read(&assemble_args.output).expect("assembled"), bytes);
        assert_eq!(
            fs::metadata(&assemble_args.output)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            assemble(&assemble_args)
                .expect_err("do not overwrite")
                .to_string()
                .contains("already exists")
        );
        assert_eq!(fs::read(&assemble_args.output).expect("preserved"), bytes);
        assert!(
            publish(&publish_args)
                .expect_err("manifest no-clobber")
                .to_string()
                .contains("already exists")
        );
        assert_eq!(
            fs::read(&publish_args.manifest).expect("preserved"),
            manifest_bytes
        );

        assemble_args.output = root.join("rejected.bin");
        assemble_args.publisher_key = SigningKey::from_bytes(&[13; 32]).verifying_key();
        assert!(matches!(
            assemble(&assemble_args)
                .expect_err("wrong publisher")
                .downcast_ref::<volparossa_content::Error>(),
            Some(volparossa_content::Error::WrongPublisher)
        ));
        assert!(!assemble_args.output.exists());
        assemble_args.publisher_key = public;
        let empty = root.join("empty-cache");
        drop(ChunkStore::create(&empty, cache_limits).expect("owned empty cache"));
        assemble_args.cache = vec![empty];
        assert!(matches!(
            assemble(&assemble_args)
                .expect_err("missing chunks")
                .downcast_ref::<volparossa_content::Error>(),
            Some(volparossa_content::Error::MissingChunk(_))
        ));
        assert!(!assemble_args.output.exists());
        assemble_args.cache = vec![root.join("not-opened"); MAX_SOURCES + 1];
        assert!(
            assemble(&assemble_args)
                .expect_err("bounded cache paths")
                .to_string()
                .contains("1 through 16")
        );

        fs::write(&publish_args.input, b"next explicit revision").expect("next input");
        publish_args.reuse_cache = true;
        publish_args.manifest = root.join("next-manifest.pb");
        publish_args.revision = 2;
        publish(&publish_args).expect("reuse an existing owned cache");
        assert_eq!(
            fs::read(&identity_path).expect("identity unchanged"),
            encrypted_identity
        );
        publish_args.manifest = root.join("foreign-cache-manifest.pb");
        publish_args.cache = root.join("unrelated-directory");
        fs::create_dir(&publish_args.cache).expect("foreign directory");
        let sentinel = publish_args.cache.join("unrelated.txt");
        fs::write(&sentinel, b"leave unchanged").expect("sentinel");
        assert!(publish(&publish_args).is_err());
        assert_eq!(
            fs::read(sentinel).expect("preserved unrelated file"),
            b"leave unchanged"
        );
        assert!(!publish_args.manifest.exists());
        publish_args.identity = Some(root.join("must-not-create-identity.key"));
        assert!(publish(&publish_args).is_err());
        assert!(!publish_args.identity.as_ref().expect("path").exists());
    }

    #[test]
    fn public_publish_contribution_is_explicit_cli_opt_in() {
        for contribute in [false, true] {
            let mut args = vec![
                "volparossa",
                "content",
                "publish",
                "--input",
                "input.bin",
                "--cache",
                "owned",
                "--manifest",
                "new.pb",
                "--name",
                "public-file",
                "--revision",
                "1",
            ];
            if contribute {
                args.push("--contribute");
            }
            let crate::CliCommand::Content { command } =
                crate::Cli::try_parse_from(args).unwrap().command
            else {
                panic!("content command expected");
            };
            let Command::Publish(args) = *command else {
                panic!("publish expected");
            };
            assert_eq!(args.contribute, contribute);
        }
    }

    #[test]
    fn network_content_commands_parse_without_unlocking_a_publisher_identity() {
        let key = hex::encode(SigningKey::from_bytes(&[17; 32]).verifying_key().to_bytes());
        for action in ["serve", "fetch"] {
            let mut args = vec![
                "volparossa",
                "content",
                action,
                "--manifest",
                "exact.pb",
                "--publisher-key",
                &key,
                "--cache",
                "owned",
            ];
            if action == "serve" {
                args.extend([
                    "--bind",
                    "127.0.0.1:18080",
                    "--advertised-hostname",
                    "provider.example",
                ]);
            } else {
                args.extend(["--output", "new.bin"]);
            }
            assert!(crate::Cli::try_parse_from(args).is_ok());
        }
        assert!(crate::Cli::try_parse_from(["volparossa", "content", "stop"]).is_ok());
        assert!(crate::Cli::try_parse_from(["volparossa", "content", "status"]).is_ok());
        assert!(
            crate::Cli::try_parse_from([
                "volparossa",
                "content",
                "serve",
                "--manifest",
                "exact.pb",
                "--cache",
                "owned",
                "--bind",
                "127.0.0.1:18080",
                "--advertised-hostname",
                "provider.example"
            ])
            .is_err()
        );
    }

    #[test]
    fn content_cli_requires_independent_trust_and_rejects_unbounded_lifetime() {
        assert!(
            crate::Cli::try_parse_from([
                "volparossa",
                "content",
                "assemble",
                "--manifest",
                "exact.pb",
                "--cache",
                "owned",
                "--output",
                "new.bin",
            ])
            .is_err()
        );
        assert!(parse_publisher_key("00").is_err());
        assert!(parse_publisher_key(&"x".repeat(64)).is_err());
        assert!(
            crate::Cli::try_parse_from([
                "volparossa",
                "content",
                "publish",
                "--input",
                "input.bin",
                "--cache",
                "owned",
                "--manifest",
                "new.pb",
                "--name",
                "example",
                "--revision",
                "1",
                "--lifetime-seconds",
                "2678401",
            ])
            .is_err()
        );
    }
}

#[cfg(test)]
mod contribution_tests {
    use super::*;
    use clap::Parser as _;
    use tokio::net::UnixListener;
    use volparossa_content::{
        VerifiedManifest, reassemble,
        transfer::{TransferLimits, pull_from_peer},
    };
    use volparossa_local_control::{
        CONTROL_PROTOCOL_VERSION, ContentReceipt, ContentTransferReady, ControlResponse,
        ControlResult, control_request::Operation, control_response::Payload, read_request,
        write_response,
    };

    const INNER: &str = "VOLPAROSSA_RECONTRIBUTE_PARENT_NETNS";

    fn limits() -> Limits {
        Limits {
            quota_bytes: 1024 * 1024,
            max_entries: 16,
            min_free_bytes: 0,
        }
    }

    #[test]
    fn contribute_cli_requires_explicit_existing_material() {
        let key = hex::encode(SigningKey::from_bytes(&[43; 32]).verifying_key().as_bytes());
        let base = [
            "volparossa",
            "content",
            "contribute",
            "--manifest",
            "original.pb",
            "--cache",
            "owned-cache",
        ];
        assert!(crate::Cli::try_parse_from(base).is_err());
        let input = [
            "volparossa",
            "content",
            "contribute",
            "--manifest",
            "original.pb",
            "--publisher-key",
            &key,
        ];
        assert!(crate::Cli::try_parse_from(input).is_err());
        assert!(
            crate::Cli::try_parse_from(input.into_iter().chain(["--input", "site.vps"])).is_ok()
        );
        assert!(
            crate::Cli::try_parse_from(input.into_iter().chain([
                "--input",
                "site.vps",
                "--cache",
                "owned-cache"
            ]))
            .is_err()
        );
        let parsed =
            crate::Cli::try_parse_from(base.into_iter().chain(["--publisher-key", &key])).unwrap();
        let crate::CliCommand::Content { command } = parsed.command else {
            panic!("content");
        };
        assert!(matches!(*command, Command::Contribute(_)));
        assert!(
            crate::Cli::try_parse_from(base.into_iter().chain([
                "--publisher-key",
                &key,
                "--identity",
                "not-used.key"
            ]))
            .is_err()
        );
    }

    #[cfg(feature = "compute")]
    #[test]
    fn training_publication_requires_explicit_existing_material() {
        let mut publication = Publish::training_bundle(TrainingPublication {
            input: "/owner/adapter.bundle".into(),
            cache: "/owner/cache".into(),
            reuse_cache: true,
            manifest: "/owner/original.pb".into(),
            name: "trained-adapter".into(),
            revision: 7,
            lifetime_seconds: 300,
            expires_not_after: 1050,
            identity: "/owner/existing.key".into(),
            passphrase_file: "/owner/passphrase".into(),
            limits: limits(),
        });
        assert!(!publication.contribute);
        assert_eq!(publication.expiry(1000).unwrap(), 1050);
        assert_eq!(publication.expiry(1049).unwrap(), 1050);
        assert!(publication.expiry(1050).is_err());
        publication.expires_not_after = None;
        assert_eq!(publication.expiry(1000).unwrap(), 1300);
        assert_eq!(
            publication.content_type,
            volparossa_content::agent_artifact::ADAPTER_CONTENT_TYPE
        );
        assert!(publication.identity.is_some() && publication.passphrase_file.is_some());
        assert_eq!(
            publication.limits.configuration(),
            serde_json::json!({
            "quota_bytes":1_048_576,"max_entries":16,"min_free_bytes":0})
        );
    }

    #[test]
    fn contribute_existing_retries_exact_signed_publication() {
        let current = fs::read_link("/proc/self/ns/net").unwrap();
        if let Some(parent) = std::env::var_os(INNER) {
            assert_ne!(current.as_os_str(), parent, "no host socket fallback");
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(retry_scenario());
            return;
        }
        let result = std::process::Command::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/run-isolated-test.sh"
        ))
        .arg(std::env::current_exe().unwrap())
        .args([
            "content::contribution_tests::contribute_existing_retries_exact_signed_publication",
            INNER,
            "none",
        ])
        .output()
        .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fn signed_retry_fixture(
        root: &Path,
        mut bytes: &[u8],
    ) -> (Contribute, VerifiedManifest, Vec<u8>) {
        let publisher_identity = SigningKey::from_bytes(&[43; 32]);
        let mut cache =
            ChunkStore::create(&root.join("source"), limits().cache_limits().unwrap()).unwrap();
        let now = now_seconds().unwrap();
        let length = bytes.len() as u64;
        let signed = volparossa_content::publish(
            &mut bytes,
            Publication {
                metadata: Metadata {
                    name: "public-retry".into(),
                    revision: 7,
                    content_type: "application/octet-stream".into(),
                },
                length,
                validity: Validity {
                    created: now,
                    expires: now + 300,
                },
            },
            &publisher_identity,
            &mut cache,
        )
        .unwrap();
        let manifest = signed
            .verify(&publisher_identity.verifying_key(), now)
            .unwrap();
        drop(cache);
        let original = signed.encode();
        fs::write(root.join("original.pb"), &original).unwrap();
        let args = Contribute::existing(
            root.join("original.pb"),
            publisher_identity.verifying_key(),
            root.join("source"),
            limits(),
        )
        .expect_manifest_id(*manifest.manifest_id());
        (args, manifest, original)
    }

    async fn retry_scenario() {
        let root = tempfile::tempdir().unwrap();
        let mut bytes = vec![b'a'; volparossa_content::CHUNK_BYTES + 1];
        *bytes.last_mut().unwrap() = b'b';
        let (args, manifest, original) = signed_retry_fixture(root.path(), &bytes);
        let input = root.path().join("signed-site.vps");
        fs::write(&input, &bytes).unwrap();
        let file_args = Contribute {
            manifest: args.manifest.clone(),
            publisher_key: args.publisher_key,
            cache: None,
            input: Some(input.clone()),
            expected_manifest_id: args.expected_manifest_id,
            limits: limits(),
        };
        // Actual bounded local RPC and chunk transfer, with simulated final service
        // receipts. This is not a provider advertisement or overlay-network proof.
        for (index, (source, serving)) in [
            (&args, false),
            (&args, true),
            (&file_args, false),
            (&file_args, true),
        ]
        .into_iter()
        .enumerate()
        {
            let socket = root.path().join(format!("control-{index}.sock"));
            let listener = UnixListener::bind(&socket).unwrap();
            let target = root.path().join(format!("destination-{index}"));
            let ((), result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    accept_contribution(listener, &original, &manifest, target, serving),
                    contribute_existing(source, &socket)
                )
            })
            .await
            .unwrap();
            if serving {
                let report = result.unwrap();
                assert_eq!(report["manifest_id"], hex::encode(manifest.manifest_id()));
                assert_eq!(report["expires_unix_seconds"], manifest.validity().expires);
                assert_eq!(report["revision"], 7);
                assert_eq!(report["original_signature_reused"], true);
                assert_eq!(report["private_keys_transferred"], false);
            } else {
                assert!(result.is_err());
            }
            assert_eq!(fs::read(&args.manifest).unwrap(), original);
        }
        let missing = root.path().join("no-control.sock");
        bytes[0] ^= 1;
        fs::write(&input, &bytes).unwrap();
        let error = contribute_existing(&file_args, &missing).await.unwrap_err();
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<volparossa_content::Error>()
                .is_some_and(|error| matches!(error, volparossa_content::Error::Integrity(_)))
        }));
        fs::write(&input, b"short").unwrap();
        let error = contribute_existing(&file_args, &missing).await.unwrap_err();
        assert!(format!("{error:#}").contains("file length differs"));
        let wrong = Contribute::existing(
            args.manifest.clone(),
            SigningKey::from_bytes(&[44; 32]).verifying_key(),
            root.path().join("source"),
            limits(),
        );
        assert!(contribute_existing(&wrong, &missing).await.is_err());
        let absent = Contribute::existing(
            args.manifest.clone(),
            args.publisher_key,
            root.path().join("absent-cache"),
            limits(),
        );
        assert!(contribute_existing(&absent, &missing).await.is_err());
        assert!(!root.path().join("absent-cache").exists());
        let different = Contribute::existing(
            args.manifest.clone(),
            args.publisher_key,
            root.path().join("source"),
            limits(),
        )
        .expect_manifest_id([0; 32]);
        let error = contribute_existing(&different, &missing)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("pinned manifest identity"));
        assert_eq!(fs::read(&args.manifest).unwrap(), original);
    }

    async fn accept_contribution(
        listener: UnixListener,
        original: &[u8],
        manifest: &VerifiedManifest,
        target: PathBuf,
        serving: bool,
    ) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await.unwrap();
        let Some(Operation::ContentImport(import)) = request.operation else {
            panic!("typed contribution");
        };
        assert_eq!(import.manifest, original);
        assert_eq!(import.publisher_key, manifest.publisher());
        assert!(
            import.contribute
                && import.allow_public_content
                && import.cache.is_empty()
                && import.limits.is_none()
        );
        let response = |diagnostic: &str, payload| ControlResponse {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            request_id: request.request_id.clone(),
            result: ControlResult::Ok as i32,
            diagnostic_code: diagnostic.into(),
            private_storage_remote_detail: None,
            payload: Some(payload),
        };
        write_response(
            &mut stream,
            &response(
                "CONTENT_TRANSFER_READY",
                Payload::ContentTransferReady(ContentTransferReady {
                    manifest_id: manifest.manifest_id().to_vec(),
                    bytes: manifest.length(),
                    chunks: u32::try_from(manifest.chunks().len()).unwrap(),
                    contribute: true,
                }),
            ),
        )
        .await
        .unwrap();
        let mut cache = ChunkStore::create(&target, limits().cache_limits().unwrap()).unwrap();
        let progress = pull_from_peer(&mut stream, manifest, &mut cache, TransferLimits::default())
            .await
            .unwrap();
        assert_eq!(progress.bytes, manifest.length());
        reassemble(
            manifest,
            &mut [&mut cache],
            now_seconds().unwrap(),
            &mut std::io::sink(),
        )
        .unwrap();
        drop(cache);
        write_response(
            &mut stream,
            &response(
                "CONTENT_OK",
                Payload::Content(ContentReceipt {
                    bytes: manifest.length(),
                    chunks: u32::try_from(manifest.chunks().len()).unwrap(),
                    serving,
                    publications: 1,
                    network_publication: true,
                    ..ContentReceipt::default()
                }),
            ),
        )
        .await
        .unwrap();
    }
}
