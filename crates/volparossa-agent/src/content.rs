//! Explicit public content serving and protected native retrieval.
//!
//! Neither browsing capture nor a default listener is enabled. Provider offers are only
//! discovery hints: every destination still passes the existing signed Exit policy.

mod background_custody;
mod cancellation;
#[cfg(feature = "compute")]
mod compute;
#[cfg(feature = "compute")]
mod compute_discovery;
#[cfg(feature = "compute")]
mod compute_remote;
mod contribution;
mod custody;
mod custody_discovery;
mod fixture_correlation;
mod https;
mod mailbox;
mod named;
#[cfg(test)]
mod named_admission_tests;
mod object_policy;
mod parallel;
mod private_storage;
mod provider_activity;
mod provider_events;
#[cfg(all(test, target_os = "linux"))]
mod provider_loop_tests;
#[cfg(all(test, target_os = "linux"))]
mod provider_session_tests;
#[cfg(feature = "compute")]
mod quote;
#[cfg(feature = "compute")]
mod quote_remote;
mod recent;
mod rediscovery;
#[cfg(all(test, feature = "compute"))]
mod refresh_tests;
mod replication;
mod replication_budget;
#[cfg(test)]
mod resume_tests;
mod storage_maintenance;
mod tls;
mod worker_budget;

use replication::ReplicationRuntime;
use replication_budget::Foreground;

use std::{future::Future, net::SocketAddr, path::PathBuf, pin::Pin, sync::Arc, time::Duration};

use ed25519_dalek::{SigningKey, VerifyingKey};
use socket2::SockRef;
use tokio::{
    net::TcpListener,
    sync::{Mutex, MutexGuard, RwLock, watch},
    task::{JoinHandle, JoinSet},
    time::{interval, timeout},
};
use volparossa_content::provider::{
    ProviderEndpoint, ProviderError, PublicationRegistry, SignedProviderOffer,
    activity::{Observer as _, Stage},
    serve_publication_with_activity,
};
use volparossa_content::transfer::{TransferError, TransferLimits};
use volparossa_content::{CacheLimits, ChunkStore, SignedManifest, Validity, VerifiedManifest};
#[cfg(test)]
use volparossa_content::{
    provider::{pull_publication_with_progress, serve_publication},
    transfer::TransferProgress,
};
use volparossa_core::CONTRIBUTION_SOCKET_PRIORITY;
use volparossa_identity::Identity;
use volparossa_local_control::{
    ContentCacheLimits, ContentFetchCacheMode, ContentFetchNameRequest, ContentFetchRequest,
    ContentReceipt, ContentServeRequest, HttpsContentFetchRequest, MAX_PROVIDER_SESSIONS,
};
use zeroize::Zeroizing;

use crate::{
    control::ControlContext,
    discovery::{ContentDiscoveryError as DiscoveryError, DiscoveryControlHandle},
    state::AgentState,
    unix_millis,
};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(600);
const OFFER_LIFETIME: u64 = 300;
// Metadata admission only, shorter than the existing 15-second selector exchange.
// The four-session serving bound still applies while a caller waits.
const REGISTRY_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(2);

enum ProviderRefresh {
    Withdrawn,
    Registered(Result<(), DiscoveryError>),
    InvalidOffer,
}

async fn refresh_provider_offer(
    automatic: bool,
    registry: &Mutex<PublicationRegistry>,
    signer: &SigningKey,
    endpoint: &ProviderEndpoint,
    discovery: &DiscoveryControlHandle,
) -> ProviderRefresh {
    if automatic {
        let registry = registry.lock().await;
        if !registry.has_live_publications(now())
            && !registry.has_mailbox()
            && !registry.has_private_storage()
            && !registry.has_custody()
            && !registry.has_compute()
            && !registry.has_quote()
        {
            drop(registry);
            let _ = discovery.withdraw_content_offer().await;
            return ProviderRefresh::Withdrawn;
        }
    }
    let Ok(offer) = make_offer(signer, endpoint.clone()) else {
        return ProviderRefresh::InvalidOffer;
    };
    ProviderRefresh::Registered(discovery.register_content_offer(offer).await.map(|_| ()))
}

async fn provider_snapshot(
    registry: &Mutex<PublicationRegistry>,
    maximum_wait: Duration,
) -> Result<PublicationRegistry, tokio::time::error::Elapsed> {
    timeout(maximum_wait, async { registry.lock().await.clone() }).await
}

async fn serve_provider_session(
    stream: tokio::net::TcpStream,
    tls: tls::ContentTlsServer,
    registry: Arc<Mutex<PublicationRegistry>>,
    activity: provider_activity::Session,
    fixture: fixture_correlation::Guard,
) -> Option<provider_events::Batch> {
    use volparossa_local_control::StorageFixtureCorrelationTerminal as Terminal;
    let observer = fixture_correlation::ProviderObserver {
        activity: &activity,
        fixture: &fixture,
    };
    let stream = fixture_correlation::Observed::provider(stream, &fixture);
    let Ok(mut stream) = tls.accept_observed(stream, &fixture).await else {
        return None;
    };
    observer.enter(Stage::RegistrySnapshot);
    // Snapshot at most 64 explicit registrations; never hold the metadata
    // lock while a background receiver waits before requesting a chunk.
    // Cache handles retain their own exclusive ownership checks.
    let Ok(registry) = provider_snapshot(&registry, REGISTRY_SNAPSHOT_TIMEOUT).await else {
        fixture.finish(Terminal::OperationError);
        observer.enter(Stage::Closing);
        // Event-state contention must not retain an already rejected connection.
        drop(stream);
        return Some(provider_events::Batch::one(
            "CONTENT_PROVIDER_REGISTRY_TIMEOUT",
        ));
    };
    let mut storage_failure = None;
    let result = serve_publication_with_activity(
        &mut stream,
        &registry,
        TransferLimits::default(),
        &mut storage_failure,
        &observer,
    )
    .await;
    if result.is_err() {
        fixture.finish(Terminal::OperationError);
    }
    observer.enter(Stage::Closing);
    match result {
        Ok(_) => {
            let result = tls::finish(&mut stream).await;
            fixture.finish(if result.is_ok() {
                Terminal::Complete
            } else {
                Terminal::OperationError
            });
            None
        }
        Err(error) => {
            // Close and return all diagnostics before releasing the session admission slot.
            drop(stream);
            Some(provider_failure_event(&error, storage_failure))
        }
    }
}

/// FIFO admission shares the caller's existing operation deadline. The local control
/// server bounds live requests; waiting creates no cache, peer stream or background task.
/// A requester leaving before readiness must also leave the mutex queue immediately.
async fn named_retrieval<'a>(
    retrieval: &'a Mutex<()>,
    stream: &mut tokio::net::UnixStream,
) -> Result<MutexGuard<'a, ()>, ContentError> {
    cancellation::until_requester_closed(stream, async { Ok(retrieval.lock().await) }).await
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ContentError {
    #[error("content input or local state is invalid")]
    Invalid,
    #[error("content operation is unavailable")]
    Unavailable,
    #[error("content operation is already active")]
    Busy,
    #[error("content policy or role does not permit this operation")]
    Policy,
    #[error("native publisher name has conflicting signed revisions")]
    NameConflict,
    #[error("native publisher name would roll back a retained revision")]
    NameRollback,
}

impl From<crate::route_setup::ContentProviderRouteError> for ContentError {
    fn from(error: crate::route_setup::ContentProviderRouteError) -> Self {
        use crate::route_setup::ContentProviderRouteError;
        match error {
            ContentProviderRouteError::Unavailable => Self::Unavailable,
            ContentProviderRouteError::RoleOverlap => Self::Policy,
        }
    }
}

/// In-memory lifecycle, sharing the existing node identity without exporting its private key.
#[derive(Clone)]
pub(crate) struct ContentRuntime {
    signer: Arc<SigningKey>,
    tls_identity: Arc<libp2p::identity::Keypair>,
    service: Arc<Mutex<Option<Service>>>,
    retrieval: Arc<Mutex<()>>,
    foreground: Arc<Foreground>,
    background_custody: Arc<background_custody::BackgroundCustody>,
    storage_maintenance: Arc<storage_maintenance::Coordinator>,
    storage_outcomes: Arc<private_storage::Outcomes>,
    provider_activity: Arc<provider_activity::Activity>,
    fixture_correlation: Arc<fixture_correlation::Correlation>,
    recent: Arc<Mutex<recent::RecentProviders>>,
    source_costs: Arc<Mutex<https::sources::SourceCosts>>,
    worker_budget: worker_budget::WorkerBudget,
    contribution: Arc<Mutex<Option<Arc<contribution::ContributionRuntime>>>>,
    #[cfg(feature = "compute")]
    compute: Arc<Mutex<Option<Arc<compute::Attachment>>>>,
    #[cfg(feature = "compute")]
    quote: Arc<Mutex<Option<quote::Attachment>>>,
    // Process-long: cancelling/detaching a service cannot create another firmware slot.
    #[cfg(feature = "compute")]
    quote_firmware: Arc<tokio::sync::Semaphore>,
    object_policy: volparossa_content::object_policy::ObjectPolicyGate,
    object_policy_owner: Arc<std::sync::OnceLock<object_policy::ObjectPolicyOwner>>,
}

struct Service {
    registry: Arc<Mutex<PublicationRegistry>>,
    endpoint: ProviderEndpoint,
    bind: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    replication: Option<Arc<ReplicationRuntime>>,
    name_lookup: bool,
    mailbox: bool,
}

struct ServiceOptions {
    replication: Option<Arc<ReplicationRuntime>>,
    name_lookup: bool,
    automatic: bool,
}

struct ServingLoop {
    listener: TcpListener,
    tls: tls::ContentTlsServer,
    registry: Arc<Mutex<PublicationRegistry>>,
    signer: Arc<SigningKey>,
    endpoint: ProviderEndpoint,
    discovery: DiscoveryControlHandle,
    stop: watch::Receiver<bool>,
    automatic: bool,
    events: Option<Arc<RwLock<AgentState>>>,
    activity: Arc<provider_activity::Activity>,
    fixture: Arc<fixture_correlation::Correlation>,
}

impl ContentRuntime {
    pub(crate) fn new(identity: &Identity) -> Result<Self, ContentError> {
        let pair = identity
            .keypair()
            .clone()
            .try_into_ed25519()
            .map_err(|_| ContentError::Invalid)?;
        let bytes = Zeroizing::new(pair.to_bytes());
        let signer = SigningKey::from_keypair_bytes(&bytes).map_err(|_| ContentError::Invalid)?;
        Ok(Self {
            signer: Arc::new(signer),
            tls_identity: Arc::new(identity.keypair().clone()),
            service: Arc::new(Mutex::new(None)),
            retrieval: Arc::new(Mutex::new(())),
            foreground: Arc::new(Foreground::default()),
            background_custody: Arc::new(background_custody::BackgroundCustody::default()),
            storage_maintenance: Arc::new(storage_maintenance::Coordinator::default()),
            storage_outcomes: Arc::new(private_storage::Outcomes::default()),
            provider_activity: Arc::new(provider_activity::Activity::default()),
            fixture_correlation: Arc::new(fixture_correlation::Correlation::default()),
            recent: Arc::new(Mutex::new(recent::RecentProviders::default())),
            source_costs: Arc::new(Mutex::new(https::sources::SourceCosts::default())),
            worker_budget: worker_budget::WorkerBudget::default(),
            contribution: Arc::new(Mutex::new(None)),
            #[cfg(feature = "compute")]
            compute: Arc::new(Mutex::new(None)),
            #[cfg(feature = "compute")]
            quote: Arc::new(Mutex::new(None)),
            #[cfg(feature = "compute")]
            quote_firmware: Arc::new(tokio::sync::Semaphore::new(1)),
            object_policy: volparossa_content::object_policy::ObjectPolicyGate::default(),
            object_policy_owner: Arc::new(std::sync::OnceLock::new()),
        })
    }

    pub(crate) fn configure_object_policy(
        &self,
        config: &volparossa_config::Config,
        trust: &std::path::Path,
        state: &std::path::Path,
        current: Option<&volparossa_policy::VerifiedManifest>,
    ) -> Result<(), ContentError> {
        let owner = object_policy::ObjectPolicyOwner::load(
            config,
            trust,
            state,
            current,
            self.object_policy.clone(),
        )?;
        self.object_policy_owner
            .set(owner)
            .map_err(|_| ContentError::Invalid)
    }

    pub(crate) fn object_policy_gate(&self) -> volparossa_content::object_policy::ObjectPolicyGate {
        self.object_policy.clone()
    }

    pub(crate) fn check_object_policy(
        &self,
        manifest: &VerifiedManifest,
    ) -> Result<(), ContentError> {
        if self.object_policy.allows_now(manifest) {
            Ok(())
        } else {
            Err(ContentError::Policy)
        }
    }

    pub(crate) async fn apply_object_policy(
        &self,
        request: volparossa_local_control::ContentPolicyApplyRequest,
        context: &ControlContext,
    ) -> Result<volparossa_local_control::ContentPolicyReceipt, ContentError> {
        use volparossa_local_control::{ContentPolicyOutcome, ContentPolicyReceipt};
        use volparossa_policy::object::ObjectOutcome;
        request.validate().map_err(|_| ContentError::Invalid)?;
        let current = context
            .state
            .read()
            .await
            .active_policy(unix_millis())
            .ok_or(ContentError::Policy)?;
        let verified = self
            .object_policy_owner
            .get()
            .ok_or(ContentError::Unavailable)?
            .apply(&request.envelope, &current)?;
        let body = verified.body();
        Ok(ContentPolicyReceipt {
            version: 1,
            manifest_id: body.subject.manifest_id.to_vec(),
            decision_hash: verified.decision_hash().to_vec(),
            decision_revision: body.decision_revision,
            policy_hash: body.policy_hash.to_vec(),
            outcome: match body.outcome {
                ObjectOutcome::Allow => ContentPolicyOutcome::Allow,
                ObjectOutcome::Deny => ContentPolicyOutcome::Deny,
                ObjectOutcome::Undetermined => ContentPolicyOutcome::Undetermined,
            } as i32,
        })
    }

    pub(crate) async fn serve(
        &self,
        request: ContentServeRequest,
        context: &ControlContext,
    ) -> Result<ContentReceipt, ContentError> {
        let mut service = self.service.try_lock().map_err(|_| ContentError::Busy)?;
        let policy = serving_policy(context).await?;
        self.check_object_policy(&verified(&request.manifest, &request.publisher_key)?)?;
        let bind: SocketAddr = request
            .bind_address
            .parse()
            .map_err(|_| ContentError::Invalid)?;
        let endpoint = ProviderEndpoint::new(&request.advertised_hostname, bind.port())
            .map_err(|_| ContentError::Invalid)?;
        policy
            .authorize_domain(
                unix_millis(),
                endpoint.hostname(),
                volparossa_policy::TransportProtocol::Tcp,
                endpoint.port(),
            )
            .map_err(|_| ContentError::Policy)?;
        let cache_limits = limits(request.limits)?;
        if let Some(active) = service.as_ref() {
            let automatic = self.contribution.lock().await.is_some();
            if active.bind != bind
                || active.endpoint != endpoint
                || active.task.is_finished()
                || active.name_lookup != request.name_lookup
            {
                return Err(ContentError::Busy);
            }
            if !match (&active.replication, &request.replication) {
                (None, None) => true,
                (Some(runtime), Some(config)) => runtime.matches(config),
                (Some(_), None) if automatic => true,
                _ => false,
            } {
                return Err(ContentError::Busy);
            }
            let mut registry = active.registry.try_lock().map_err(|_| ContentError::Busy)?;
            register(&mut registry, &request, cache_limits)?;
            let mut receipt = serving_receipt(&registry)?;
            drop(registry);
            if let Some(replication) = &active.replication {
                replication.receipt(&mut receipt).await?;
            }
            return Ok(receipt);
        }
        let mut registry = PublicationRegistry::new();
        registry.set_object_policy_gate(self.object_policy.clone());
        register(&mut registry, &request, cache_limits)?;
        let replication = request
            .replication
            .map(|config| ReplicationRuntime::create(config, &mut registry))
            .transpose()?;
        let mut receipt = serving_receipt(&registry)?;
        if let Some(runtime) = &replication {
            runtime.receipt(&mut receipt).await?;
        }
        *service = Some(
            self.start_service(
                context,
                bind,
                endpoint,
                registry,
                ServiceOptions {
                    replication,
                    name_lookup: request.name_lookup,
                    automatic: false,
                },
            )
            .await?,
        );
        Ok(receipt)
    }

    /// Shared listener lifecycle. An automatic empty registry is deliberately not advertised.
    async fn start_service(
        &self,
        context: &ControlContext,
        bind: SocketAddr,
        endpoint: ProviderEndpoint,
        mut registry: PublicationRegistry,
        options: ServiceOptions,
    ) -> Result<Service, ContentError> {
        registry.set_object_policy_gate(self.object_policy.clone());
        let tls = tls::ContentTlsServer::new(&self.tls_identity, endpoint.hostname())
            .map_err(|_| ContentError::Unavailable)?;
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|_| ContentError::Unavailable)?;
        SockRef::from(&listener)
            .set_priority(CONTRIBUTION_SOCKET_PRIORITY)
            .map_err(|_| ContentError::Unavailable)?;
        // The listener and a verified registration exist before announcing service availability.
        if !options.automatic
            || registry.has_live_publications(now())
            || registry.has_compute()
            || registry.has_quote()
        {
            context
                .discovery
                .register_content_offer(self.offer(endpoint.clone())?)
                .await
                .map_err(|_| ContentError::Unavailable)?;
        }
        let registry = Arc::new(Mutex::new(registry));
        let (stop, receiver) = watch::channel(false);
        let serving = ServingLoop {
            listener,
            tls,
            registry: Arc::clone(&registry),
            signer: Arc::clone(&self.signer),
            endpoint: endpoint.clone(),
            discovery: context.discovery.clone(),
            stop: receiver,
            automatic: options.automatic,
            events: Some(Arc::clone(&context.state)),
            activity: Arc::clone(&self.provider_activity),
            fixture: Arc::clone(&self.fixture_correlation),
        };
        let listener_stopped = stop.clone();
        let task = tokio::spawn(async move {
            Self::serve_loop_inner(serving).await;
            // An automatic worker cannot re-advertise after its carrying listener exits.
            let _ = listener_stopped.send(true);
        });
        Ok(Service {
            registry,
            endpoint,
            bind,
            stop,
            task,
            replication: options.replication,
            name_lookup: options.name_lookup,
            mailbox: false,
        })
    }

    fn offer(&self, endpoint: ProviderEndpoint) -> Result<SignedProviderOffer, ContentError> {
        make_offer(&self.signer, endpoint)
    }

    async fn serve_loop(
        listener: TcpListener,
        tls: tls::ContentTlsServer,
        registry: Arc<Mutex<PublicationRegistry>>,
        signer: Arc<SigningKey>,
        endpoint: ProviderEndpoint,
        discovery: DiscoveryControlHandle,
        stop: watch::Receiver<bool>,
    ) {
        Self::serve_loop_inner(ServingLoop {
            listener,
            tls,
            registry,
            signer,
            endpoint,
            discovery,
            stop,
            automatic: false,
            events: None,
            activity: Arc::new(provider_activity::Activity::default()),
            fixture: Arc::new(fixture_correlation::Correlation::default()),
        })
        .await;
    }

    async fn serve_loop_inner(server: ServingLoop) {
        Self::serve_loop_with_refresh(server, interval(Duration::from_secs(60))).await;
    }

    async fn serve_loop_with_refresh(server: ServingLoop, mut refresh: tokio::time::Interval) {
        let ServingLoop {
            listener,
            tls,
            registry,
            signer,
            endpoint,
            discovery,
            mut stop,
            automatic,
            events,
            activity,
            fixture,
        } = server;
        let mut sessions = JoinSet::new();
        let mut event_drain = provider_events::Drain::default();
        refresh.tick().await;
        let mut registration_pending = false;
        // Keep the bounded discovery RPC owned here, not inside a select branch or
        // a detached task: accepting TLS, joining sessions and stopping must remain
        // pollable while its reply (or the automatic registry check) is pending.
        let mut refresh_work: Option<Pin<Box<dyn Future<Output = ProviderRefresh> + Send + '_>>> =
            None;
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() { break; }
                }
                _ = refresh.tick() => {
                    // Consume ticks while pending; only a timer tick, never completion
                    // itself, may start another refresh. Never queue overlapping work.
                    if refresh_work.is_none() {
                        refresh_work = Some(Box::pin(refresh_provider_offer(
                            automatic, &registry, &signer, &endpoint, &discovery,
                        )));
                    }
                }
                outcome = async {
                    if let Some(work) = refresh_work.as_mut() {
                        work.await
                    } else {
                        std::future::pending().await
                    }
                }, if refresh_work.is_some() => {
                    refresh_work = None;
                    match outcome {
                        ProviderRefresh::Withdrawn => {}
                        ProviderRefresh::InvalidOffer => break,
                        ProviderRefresh::Registered(Ok(())) => {
                            if registration_pending {
                                event_drain.enqueue(provider_events::Batch::one("CONTENT_PROVIDER_REGISTRATION_RECOVERED"));
                            }
                            registration_pending = false;
                        }
                        ProviderRefresh::Registered(Err(DiscoveryError::Busy | DiscoveryError::Timeout)) => {
                            // Keep the exact bound listener/registry, not the old advertisement's
                            // authority. Discovery still expires/withdraws unrefreshed offers;
                            // clients still verify their independently signed offer's TTL.
                            // Retry only on the next existing tick, never by restarting work.
                            registration_pending = true;
                            event_drain.enqueue(provider_events::Batch::one("CONTENT_PROVIDER_REGISTRATION_RETRY_PENDING"));
                        }
                        ProviderRefresh::Registered(Err(_)) => {
                            event_drain.enqueue(provider_events::Batch::one("CONTENT_PROVIDER_REGISTRATION_FAILED"));
                            break;
                        }
                    }
                }
                accepted = listener.accept(), if sessions.len() < MAX_PROVIDER_SESSIONS => {
                    let Ok((stream, _source)) = accepted else { break; };
                    if SockRef::from(&stream).set_priority(CONTRIBUTION_SOCKET_PRIORITY).is_err() {
                        continue;
                    }
                    let registry = Arc::clone(&registry);
                    let tls = tls.clone();
                    let activity = activity.begin();
                    let fixture = fixture.provider();
                    sessions.spawn(serve_provider_session(
                        stream, tls, registry, activity, fixture,
                    ));
                }
                Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                    if let Ok(Some(batch)) = result {
                        event_drain.enqueue(batch);
                    }
                }
                () = event_drain.flush(events.as_ref()), if event_drain.has_pending() => {}
            }
        }
        // Close any outstanding RPC reply before withdrawing the listener's offer.
        drop(refresh_work);
        drop(listener);
        sessions.abort_all();
        while let Some(result) = sessions.join_next().await {
            if let Ok(Some(batch)) = result {
                event_drain.enqueue(batch);
            }
        }
        let _ = discovery.withdraw_content_offer().await;
    }

    pub(crate) fn provider_activity(&self) -> volparossa_local_control::ContentProviderActivity {
        self.provider_activity.snapshot()
    }

    pub(crate) async fn stop(
        &self,
        discovery: &DiscoveryControlHandle,
    ) -> Result<ContentReceipt, ContentError> {
        let mut current = self.service.lock().await;
        #[cfg(feature = "compute")]
        if let Some(attachment) = self.compute.lock().await.take() {
            attachment.deactivate();
        }
        #[cfg(feature = "compute")]
        if let Some(attachment) = self.quote.lock().await.take() {
            attachment.stop().await;
        }
        if let Some(service) = current.take() {
            let _ = service.stop.send(true);
            if let Some(contribution) = self.contribution.lock().await.take() {
                contribution.stop().await;
            }
            if let Some(replication) = service.replication {
                replication.stop().await;
            }
            let mut task = service.task;
            if timeout(Duration::from_secs(20), &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
        discovery
            .withdraw_content_offer()
            .await
            .map_err(|_| ContentError::Unavailable)?;
        Ok(ContentReceipt::default())
    }

    pub(crate) async fn status(
        &self,
        context: &ControlContext,
    ) -> Result<ContentReceipt, ContentError> {
        let service = self.service.try_lock().map_err(|_| ContentError::Busy)?;
        let (serving, publications) = if let Some(service) = service.as_ref() {
            let registry = service
                .registry
                .try_lock()
                .map_err(|_| ContentError::Busy)?;
            (
                !service.task.is_finished(),
                u32::try_from(registry.len()).map_err(|_| ContentError::Invalid)?,
            )
        } else {
            (false, 0)
        };
        let mut receipt = ContentReceipt {
            serving,
            publications,
            control_relay_peer_id: context
                .routes
                .content_discovery_control()
                .await
                .map(|peer| peer.to_string())
                .unwrap_or_default(),
            ..ContentReceipt::default()
        };
        if let Some(replication) = service.as_ref().and_then(|s| s.replication.as_ref()) {
            replication.receipt(&mut receipt).await?;
        }
        Ok(receipt)
    }

    pub(crate) async fn fetch(
        &self,
        request: ContentFetchRequest,
        context: &ControlContext,
    ) -> Result<ContentReceipt, ContentError> {
        let manifest = verified(&request.manifest, &request.publisher_key)?;
        self.check_object_policy(&manifest)?;
        let foreground = self.foreground.enter();
        let retrieval = self.retrieval.try_lock().map_err(|_| ContentError::Busy)?;
        let result = tokio::select! {
            biased;
            () = self.object_policy.wait_until_withheld(&manifest) => Err(ContentError::Policy),
            result = timeout(OPERATION_TIMEOUT, Self::fetch_inner(request, context)) => result.map_err(|_| ContentError::Unavailable)?,
        };
        drop(retrieval);
        drop(foreground);
        if result.is_ok() {
            self.start_replication(context).await;
        }
        result
    }

    pub(crate) async fn fetch_https(
        &self,
        request: HttpsContentFetchRequest,
        context: &ControlContext,
    ) -> Result<ContentReceipt, ContentError> {
        let foreground = self.foreground.enter();
        let retrieval = self.retrieval.try_lock().map_err(|_| ContentError::Busy)?;
        let result = timeout(OPERATION_TIMEOUT, https::fetch(request, context))
            .await
            .map_err(|_| ContentError::Unavailable)?;
        drop(retrieval);
        drop(foreground);
        if result.is_ok() {
            self.start_replication(context).await;
        }
        result
    }

    pub(crate) async fn download_https(
        &self,
        request: HttpsContentFetchRequest,
        context: &ControlContext,
        stream: &mut tokio::net::UnixStream,
        request_id: &[u8],
        ready_sent: &mut bool,
    ) -> Result<(), ContentError> {
        let foreground = self.foreground.enter();
        let retrieval = self.retrieval.try_lock().map_err(|_| ContentError::Busy)?;
        let result = timeout(
            OPERATION_TIMEOUT,
            https::download(request, context, stream, request_id, ready_sent),
        )
        .await
        .map_err(|_| ContentError::Unavailable)?;
        drop(retrieval);
        drop(foreground);
        if result.is_ok() {
            self.start_replication(context).await;
        }
        result
    }

    pub(crate) async fn fetch_name(
        &self,
        request: ContentFetchNameRequest,
        context: &ControlContext,
        stream: &mut tokio::net::UnixStream,
        request_id: &[u8],
        ready_sent: &mut bool,
    ) -> Result<(), ContentError> {
        let allow_replication =
            !request.cache_only && request.cache_mode == ContentFetchCacheMode::CallerPath as i32;
        let foreground = self.foreground.enter();
        let result = timeout(OPERATION_TIMEOUT, async {
            // A concurrent follower refresh cannot reject a selected source download
            // merely because it currently owns retrieval. Waiting consumes the same
            // 600-second budget as the protected lookup and actual body transfer.
            let _retrieval = named_retrieval(&self.retrieval, stream).await?;
            Box::pin(named::download(
                request, context, stream, request_id, ready_sent,
            ))
            .await
        })
        .await
        .map_err(|_| ContentError::Unavailable)?;
        drop(foreground);
        if result.is_ok() && allow_replication {
            self.start_replication(context).await;
        }
        result
    }

    async fn start_replication(&self, context: &ControlContext) {
        let Ok(service) = self.service.try_lock() else {
            return;
        };
        let Some(service) = service.as_ref().filter(|s| !s.task.is_finished()) else {
            return;
        };
        let Some(replication) = &service.replication else {
            return;
        };
        replication
            .start(
                context.clone(),
                Arc::clone(&service.registry),
                Arc::clone(&self.foreground),
                service.stop.subscribe(),
            )
            .await;
    }

    async fn remember_provider(
        &self,
        peer: libp2p::PeerId,
        offer: volparossa_content::provider::VerifiedProviderOffer,
        manifest: [u8; 32],
    ) {
        let Ok(service) = self.service.try_lock() else {
            return;
        };
        if let Some(replication) = service.as_ref().and_then(|s| s.replication.as_ref()) {
            replication.remember(peer, offer, manifest).await;
        }
    }

    async fn fetch_inner(
        request: ContentFetchRequest,
        context: &ControlContext,
    ) -> Result<ContentReceipt, ContentError> {
        let manifest = verified(&request.manifest, &request.publisher_key)?;
        let output = PathBuf::from(request.output);
        if output.try_exists().map_err(|_| ContentError::Invalid)? {
            return Err(ContentError::Invalid);
        }
        let mut store =
            download_cache(&request.cache, limits(request.limits)?, request.reuse_cache)?;
        let policy = {
            let state = context.state.read().await;
            if !state.roles().client {
                return Err(ContentError::Policy);
            }
            state
                .active_policy(unix_millis())
                .ok_or(ContentError::Policy)?
        };
        // No plain-TCP, single-path or direct-provider fallback exists here.
        let connected = Box::pin(context.routes.connect_tcp(
            &context.config,
            &context.discovery,
            &context.helper,
        ))
        .await;
        if connected.is_err() {
            content_event(context, "CONTENT_FETCH_ROUTE_UNAVAILABLE").await;
            return Err(ContentError::Unavailable);
        }
        let Some(control_peer) = context.routes.content_discovery_control().await else {
            content_event(context, "CONTENT_FETCH_CONTROL_UNAVAILABLE").await;
            return Err(ContentError::Unavailable);
        };
        content_event(context, "CONTENT_FETCH_ROUTE_READY").await;
        let (provider_peer_ids, peer_bytes) =
            Self::pull_registered_providers(context, &manifest, &mut store, &policy, control_peer)
                .await?;
        let bytes =
            volparossa_content::reassemble_to_file(&manifest, &mut [&mut store], now(), &output)
                .map_err(|_| ContentError::Unavailable)?;
        context
            .content
            .contribute_native(
                SignedManifest::decode(&request.manifest).map_err(|_| ContentError::Invalid)?,
                manifest.clone(),
                PathBuf::from(&request.cache),
                limits(request.limits)?,
            )
            .await;
        Ok(ContentReceipt {
            bytes,
            chunks: u32::try_from(manifest.chunks().len()).map_err(|_| ContentError::Invalid)?,
            providers_used: u32::try_from(provider_peer_ids.len())
                .map_err(|_| ContentError::Invalid)?,
            provider_peer_ids,
            control_relay_peer_id: control_peer.to_string(),
            peer_bytes,
            ..ContentReceipt::default()
        })
    }

    /// Shared native/HTTPS chunk retrieval. This borrows only the verified native chunk
    /// authority; HTTPS callers must retain their separate original origin authorization.
    async fn pull_registered_providers(
        context: &ControlContext,
        manifest: &VerifiedManifest,
        store: &mut ChunkStore,
        policy: &volparossa_policy::VerifiedManifest,
        control_peer: libp2p::PeerId,
    ) -> Result<(Vec<String>, u64), ContentError> {
        rediscovery::pull(context, manifest, store, policy, control_peer).await
    }

    /// Reuse the same bounded provider set after a name-metadata round; no second discovery.
    async fn pull_providers(
        context: &ControlContext,
        manifest: &VerifiedManifest,
        store: &mut ChunkStore,
        policy: &volparossa_policy::VerifiedManifest,
        providers: Vec<crate::discovery::DiscoveredContentProvider>,
    ) -> Result<(Vec<String>, u64), ContentError> {
        Box::pin(parallel::pull(context, manifest, store, policy, providers)).await
    }
}

fn register(
    registry: &mut PublicationRegistry,
    request: &ContentServeRequest,
    cache_limits: CacheLimits,
) -> Result<(), ContentError> {
    let root = PathBuf::from(&request.cache);
    let key: [u8; 32] = request
        .publisher_key
        .as_slice()
        .try_into()
        .map_err(|_| ContentError::Invalid)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| ContentError::Invalid)?;
    let signed = SignedManifest::decode(&request.manifest).map_err(|_| ContentError::Invalid)?;
    let result = if request.replication.is_some() {
        registry.register_shareable(signed, &key, root, cache_limits, now())
    } else {
        // Preserve the original transport envelope for exact digest queries. Retaining it
        // does not enable name lookup, incidental replication or any new consumer trust.
        registry.register_signed(signed, &key, root, cache_limits, now())
    };
    result.map_err(|_| ContentError::Invalid)?;
    registry.set_name_lookup(request.name_lookup);
    Ok(())
}

fn make_offer(
    signer: &SigningKey,
    endpoint: ProviderEndpoint,
) -> Result<SignedProviderOffer, ContentError> {
    let created = now();
    SignedProviderOffer::sign(
        signer,
        endpoint,
        Validity {
            created,
            expires: created + OFFER_LIFETIME,
        },
    )
    .map_err(|_| ContentError::Invalid)
}

fn now() -> u64 {
    unix_millis() / 1000
}

fn check_publication_time(manifest: &VerifiedManifest) -> Result<(), ContentError> {
    let validity = manifest.validity();
    if !(validity.created..validity.expires).contains(&now()) {
        return Err(ContentError::Invalid);
    }
    Ok(())
}

async fn content_event(context: &ControlContext, code: &'static str) {
    context.state.write().await.log(
        volparossa_local_control::LogLevel::Info,
        code,
        unix_millis(),
    );
}

fn provider_failure_event(
    error: &ProviderError,
    storage_failure: Option<volparossa_content::private_storage::wire::diagnostic::Failure>,
) -> provider_events::Batch {
    // One fixed batch preserves the historical category and both closed diagnostic tuples.
    provider_events::Batch::new([
        Some(provider_error_code(error)),
        storage_failure
            .map(volparossa_content::private_storage::wire::diagnostic::Failure::event_code),
        storage_failure.and_then(
            volparossa_content::private_storage::wire::diagnostic::Failure::payload_io_event_code,
        ),
    ])
}

// Closed categories only: never format an error containing a path, chunk ID or peer input.
fn provider_error_code(error: &ProviderError) -> &'static str {
    match error {
        ProviderError::Content(error) | ProviderError::Transfer(TransferError::Content(error)) => {
            use volparossa_content::Error;
            match error {
                Error::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    "CONTENT_PROVIDER_CACHE_BUSY"
                }
                Error::Io(_) => "CONTENT_PROVIDER_CACHE_IO",
                Error::InvalidStore => "CONTENT_PROVIDER_CACHE_INVALID",
                Error::Integrity(_) => "CONTENT_PROVIDER_CHUNK_INTEGRITY",
                Error::MissingChunk(_) => "CONTENT_PROVIDER_CHUNK_MISSING",
                Error::Quota => "CONTENT_PROVIDER_CACHE_QUOTA",
                Error::Expired => "CONTENT_PROVIDER_CONTENT_EXPIRED",
                _ => "CONTENT_PROVIDER_CONTENT_INVALID",
            }
        }
        ProviderError::Missing => "CONTENT_PROVIDER_SELECTOR_MISSING",
        ProviderError::Unavailable => "CONTENT_PROVIDER_SELECTOR_UNAVAILABLE",
        ProviderError::Io(_) => "CONTENT_PROVIDER_SELECTOR_IO",
        ProviderError::Timeout => "CONTENT_PROVIDER_SELECTOR_TIMEOUT",
        ProviderError::Protocol => "CONTENT_PROVIDER_SELECTOR_PROTOCOL",
        ProviderError::Transfer(TransferError::Io(_)) => "CONTENT_PROVIDER_CHUNK_IO",
        ProviderError::Transfer(TransferError::Timeout) => "CONTENT_PROVIDER_CHUNK_TIMEOUT",
        ProviderError::Transfer(TransferError::Protocol) => "CONTENT_PROVIDER_CHUNK_PROTOCOL",
        ProviderError::Transfer(TransferError::Limit) => "CONTENT_PROVIDER_CHUNK_LIMIT",
        _ => "CONTENT_PROVIDER_REJECTED",
    }
}

fn serving_receipt(registry: &PublicationRegistry) -> Result<ContentReceipt, ContentError> {
    Ok(ContentReceipt {
        serving: true,
        publications: u32::try_from(registry.len()).map_err(|_| ContentError::Invalid)?,
        ..ContentReceipt::default()
    })
}

async fn serving_policy(
    context: &ControlContext,
) -> Result<volparossa_policy::VerifiedManifest, ContentError> {
    let state = context.state.read().await;
    if !state.roles().relay {
        return Err(ContentError::Policy);
    }
    state
        .active_policy(unix_millis())
        .ok_or(ContentError::Policy)
}

fn verified(bytes: &[u8], key: &[u8]) -> Result<VerifiedManifest, ContentError> {
    let key: [u8; 32] = key.try_into().map_err(|_| ContentError::Invalid)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| ContentError::Invalid)?;
    SignedManifest::decode(bytes)
        .and_then(|signed| signed.verify(&key, now()))
        .map_err(|_| ContentError::Invalid)
}

fn limits(value: Option<ContentCacheLimits>) -> Result<CacheLimits, ContentError> {
    let value = value.ok_or(ContentError::Invalid)?;
    Ok(CacheLimits {
        max_bytes: value.quota_bytes,
        max_entries: value.max_entries as usize,
        min_free_bytes: value.min_free_bytes,
    })
}

fn download_cache(
    path: &str,
    limits: CacheLimits,
    reuse: bool,
) -> Result<ChunkStore, ContentError> {
    let root = PathBuf::from(path);
    if reuse {
        ChunkStore::open(&root, limits)
    } else {
        ChunkStore::create(&root, limits)
    }
    .map_err(|_| ContentError::Invalid)
}

fn complete(manifest: &VerifiedManifest, store: &mut ChunkStore) -> Result<bool, ContentError> {
    for chunk in manifest.chunks() {
        if store
            .get(chunk.id())
            .map_err(|_| ContentError::Invalid)?
            .is_none()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod provider_diagnostic_tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_waits_for_metadata_owner_and_releases_lock_before_serving() {
        let registry = Mutex::new(PublicationRegistry::default());
        let owner = registry.lock().await;
        let snapshot = provider_snapshot(&registry, REGISTRY_SNAPSHOT_TIMEOUT);
        tokio::pin!(snapshot);
        tokio::select! {
            biased;
            _ = &mut snapshot => panic!("a held metadata lock must not fail or admit immediately"),
            () = tokio::task::yield_now() => {},
        }
        drop(owner);
        let snapshot = snapshot.await.unwrap();
        assert_eq!(snapshot.len(), 0);
        assert!(registry.try_lock().is_ok());
    }

    #[tokio::test]
    async fn snapshot_deadline_drops_waiter_without_poisoning_the_registry() {
        let registry = Mutex::new(PublicationRegistry::default());
        let owner = registry.lock().await;
        assert!(provider_snapshot(&registry, Duration::ZERO).await.is_err());
        drop(owner);
        assert!(
            provider_snapshot(&registry, REGISTRY_SNAPSHOT_TIMEOUT)
                .await
                .is_ok()
        );
        assert!(REGISTRY_SNAPSHOT_TIMEOUT < TransferLimits::default().exchange_timeout);
    }

    #[test]
    fn fixed_categories_preserve_stage_and_never_expose_error_payload() {
        let secret = "/private/cache/secret-object-and-hostname";
        let cases = [
            (
                ProviderError::Content(volparossa_content::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    secret,
                ))),
                "CONTENT_PROVIDER_CACHE_BUSY",
            ),
            (
                ProviderError::Unavailable,
                "CONTENT_PROVIDER_SELECTOR_UNAVAILABLE",
            ),
            (ProviderError::Missing, "CONTENT_PROVIDER_SELECTOR_MISSING"),
            (
                ProviderError::Transfer(TransferError::Io(std::io::Error::other(secret))),
                "CONTENT_PROVIDER_CHUNK_IO",
            ),
            (
                ProviderError::Io(std::io::Error::other(secret)),
                "CONTENT_PROVIDER_SELECTOR_IO",
            ),
        ];
        for (error, expected) in cases {
            let code = provider_error_code(&error);
            assert_eq!(code, expected);
            assert!(!code.contains(secret));
        }
    }
}
