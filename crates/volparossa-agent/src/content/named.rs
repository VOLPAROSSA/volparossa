//! Explicit native name resolution over protected provider streams, never global latestness.

use std::{fs, os::unix::fs::PermissionsExt as _, path::PathBuf, time::Duration};

use ed25519_dalek::VerifyingKey;
use tokio::{net::UnixStream, time::timeout};
use volparossa_content::provider::named::{NameQuery, NameResolution, lookup_publication};
use volparossa_content::transfer::{TransferLimits, serve_peer};
use volparossa_content::{CacheLimits, ChunkStore, SignedManifest, VerifiedManifest};
use volparossa_local_control::{
    CONTROL_PROTOCOL_VERSION, ContentFetchCacheMode, ContentFetchNameRequest, ContentReceipt,
    ControlResponse, ControlResult, NamedContentTransferReady, control_response::Payload,
    write_response,
};
use volparossa_policy::VerifiedManifest as VerifiedPolicy;

use super::{ContentError, ContentRuntime, download_cache, limits, now, tls};
use crate::{control::ControlContext, discovery::DiscoveredContentProvider, unix_millis};

const METADATA_ROUND_TIMEOUT: Duration = Duration::from_secs(90);

fn request_local_cache(
    request: &mut ContentFetchNameRequest,
) -> Result<Option<tempfile::TempDir>, ContentError> {
    if request
        .ephemeral_cache_limits()
        .map_err(|_| ContentError::Invalid)?
        .is_none()
    {
        return Ok(None);
    }
    let temporary = tempfile::Builder::new()
        .prefix(".volparossa-named-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| ContentError::Invalid)?;
    request.cache = temporary
        .path()
        .join("cache")
        .to_str()
        .ok_or(ContentError::Invalid)?
        .to_owned();
    Ok(Some(temporary))
}

struct Selected {
    signed: SignedManifest,
    manifest: VerifiedManifest,
}

struct PreparedDownload {
    selected: Selected,
    query: NameQuery,
    // None means an explicitly permitted local cache hit, never permission to fetch without policy.
    policy: Option<VerifiedPolicy>,
    store: ChunkStore,
    source_root: PathBuf,
    source_limits: CacheLimits,
    receipt: ContentReceipt,
}

fn consumer_requirements(
    request: &ContentFetchNameRequest,
    manifest: &VerifiedManifest,
) -> Result<(), ContentError> {
    if request
        .expected_content_type
        .as_ref()
        .is_some_and(|expected| expected != &manifest.metadata().content_type)
        || request
            .max_object_bytes
            .is_some_and(|maximum| manifest.length() > maximum)
        || request
            .expected_manifest_id
            .as_ref()
            .is_some_and(|expected| expected.as_slice() != manifest.manifest_id())
    {
        return Err(ContentError::Invalid);
    }
    Ok(())
}

fn cache_error(error: &volparossa_content::Error) -> ContentError {
    match error {
        volparossa_content::Error::NameConflict => ContentError::NameConflict,
        volparossa_content::Error::NameRollback => ContentError::NameRollback,
        _ => ContentError::Invalid,
    }
}

/// Persist every authenticated higher observation even when later bytes are unavailable.
/// Lower observations cannot replace the best candidate. A higher revision can resolve an
/// earlier publisher conflict, but peer arrival order never selects one branch of a conflict.
fn observe(
    store: &mut ChunkStore,
    selected: &mut Option<Selected>,
    signed: &SignedManifest,
    manifest: &VerifiedManifest,
) -> Result<(), ContentError> {
    match store.observe_name_revision(manifest, now()) {
        Ok(_)
        | Err(volparossa_content::Error::NameConflict | volparossa_content::Error::NameRollback) => {
        }
        Err(error) => return Err(cache_error(&error)),
    }
    if selected
        .as_ref()
        .is_none_or(|old| manifest.metadata().revision > old.manifest.metadata().revision)
    {
        *selected = Some(Selected {
            signed: signed.clone(),
            manifest: manifest.clone(),
        });
    }
    Ok(())
}

fn selected_at_floor(
    store: &ChunkStore,
    publisher: &[u8; 32],
    name: &str,
    selected: Option<Selected>,
) -> Result<Selected, ContentError> {
    let floor = store
        .name_revision_floor(publisher, name)
        .map_err(|error| cache_error(&error))?;
    if floor
        .as_ref()
        .is_some_and(volparossa_content::RevisionPin::conflicted)
    {
        return Err(ContentError::NameConflict);
    }
    let selected = selected.ok_or(ContentError::Unavailable)?;
    let pin = floor.ok_or(ContentError::Invalid)?;
    if selected.manifest.metadata().revision != pin.revision()
        || selected.manifest.manifest_id() != pin.manifest_id()
    {
        return Err(ContentError::NameRollback);
    }
    Ok(selected)
}

async fn checked_policy(
    context: &ControlContext,
    original: &VerifiedPolicy,
) -> Result<VerifiedPolicy, ContentError> {
    let state = context.state.read().await;
    let current = state
        .active_policy(unix_millis())
        .ok_or(ContentError::Policy)?;
    if !state.roles().client || current.policy_hash() != original.policy_hash() {
        return Err(ContentError::Policy);
    }
    Ok(current)
}

async fn checked_download_access(
    context: &ControlContext,
    policy: Option<&VerifiedPolicy>,
) -> Result<(), ContentError> {
    if let Some(policy) = policy {
        checked_policy(context, policy).await?;
    } else if !context.state.read().await.roles().client {
        return Err(ContentError::Policy);
    }
    Ok(())
}

/// Purely local lookup: no discovery, route, provider or contribution call is reachable here.
fn cached_selection(
    store: &mut ChunkStore,
    query: &NameQuery,
) -> Result<(Selected, ContentReceipt), ContentError> {
    let signed = store
        .cached_named_manifest(query.publisher(), query.name(), query.min_revision(), now())
        .map_err(|error| cache_error(&error))?
        .ok_or(ContentError::Unavailable)?;
    let manifest = query
        .verify_candidate(&signed, now())
        .map_err(|_| ContentError::Unavailable)?;
    let bytes =
        volparossa_content::reassemble(&manifest, &mut [store], now(), &mut std::io::sink())
            .map_err(|_| ContentError::Unavailable)?;
    let receipt = ContentReceipt {
        bytes,
        chunks: u32::try_from(manifest.chunks().len()).map_err(|_| ContentError::Invalid)?,
        ..ContentReceipt::default()
    };
    Ok((Selected { signed, manifest }, receipt))
}

fn preferred_selection(
    request: &ContentFetchNameRequest,
    store: &mut ChunkStore,
    query: &NameQuery,
) -> Result<Option<(Selected, ContentReceipt)>, ContentError> {
    if !request.prefer_cached || request.cache_only {
        return Ok(None);
    }
    match cached_selection(store, query) {
        Ok((selected, receipt)) => {
            // A cached revision of another requested exact identity is a cache miss,
            // not a substitute for that identity. Network selection still honors the floor.
            if consumer_requirements(request, &selected.manifest).is_err() {
                return Ok(None);
            }
            Ok(Some((selected, receipt)))
        }
        Err(ContentError::Unavailable) => Ok(None),
        Err(error) => Err(error),
    }
}

async fn metadata_round(
    context: &ControlContext,
    policy: &VerifiedPolicy,
    query: &NameQuery,
    providers: &[DiscoveredContentProvider],
    store: &mut ChunkStore,
) -> Result<Option<Selected>, ContentError> {
    let mut selected = None;
    for provider in providers {
        if !context
            .routes
            .content_provider_is_distinct(&provider.peer_id)
            .await
            || provider.offer.validity().expires <= now()
        {
            continue;
        }
        let current = checked_policy(context, policy).await?;
        let endpoint = provider.offer.endpoint();
        let Ok(mut flow) = context
            .routes
            .open_content_stream(
                &current,
                endpoint.hostname(),
                endpoint.port(),
                unix_millis(),
            )
            .await
        else {
            super::content_event(context, "CONTENT_NAME_ROUTE_UNAVAILABLE").await;
            continue;
        };
        let Ok(mut stream) =
            tls::connect(flow.stream_mut(), provider.peer_id, &provider.offer).await
        else {
            super::content_event(context, "CONTENT_NAME_TLS_UNAVAILABLE").await;
            continue;
        };
        let response = lookup_publication(
            &mut stream,
            query,
            TransferLimits {
                exchange_timeout: Duration::from_secs(5),
                session_timeout: Duration::from_secs(10),
                max_requests: 1,
                max_bytes: volparossa_content::MAX_MANIFEST_BYTES as u64,
            },
        )
        .await;
        // Persist signed observations before a potentially failing close/next provider/chunk read.
        match &response {
            Ok(NameResolution::Candidate(candidate)) => {
                observe(
                    store,
                    &mut selected,
                    candidate.signed(),
                    candidate.manifest(),
                )?;
            }
            Ok(NameResolution::Conflict(candidates)) => {
                for candidate in candidates.iter() {
                    observe(
                        store,
                        &mut selected,
                        candidate.signed(),
                        candidate.manifest(),
                    )?;
                }
            }
            Ok(NameResolution::Missing) | Err(_) => {}
        }
        if response.is_ok() && tls::finish(&mut stream).await.is_err() {
            return Err(ContentError::Unavailable);
        }
        drop(stream);
        if response.is_ok() && tls::finish(flow.stream_mut()).await.is_err() {
            return Err(ContentError::Unavailable);
        }
        flow.shutdown();
    }
    Ok(selected)
}

async fn retrieve(
    request: ContentFetchNameRequest,
    context: &ControlContext,
) -> Result<PreparedDownload, ContentError> {
    if request.cache_only && !request.reuse_cache {
        return Err(ContentError::Invalid);
    }
    let publisher = request
        .publisher_key
        .as_slice()
        .try_into()
        .map_err(|_| ContentError::Invalid)?;
    let query = NameQuery::new(publisher, &request.name, request.min_revision.unwrap_or(0))
        .map_err(|_| ContentError::Invalid)?;
    let cache_limits = limits(request.limits)?;
    let mut store = download_cache(&request.cache, cache_limits, request.reuse_cache)?;
    checked_download_access(context, None).await?;
    let cached = if request.cache_only {
        let (selected, receipt) = cached_selection(&mut store, &query)?;
        consumer_requirements(&request, &selected.manifest)?;
        Some((selected, receipt))
    } else {
        preferred_selection(&request, &mut store, &query)?
    };
    if let Some((selected, receipt)) = cached {
        context.content.check_object_policy(&selected.manifest)?;
        return Ok(PreparedDownload {
            selected,
            query,
            policy: None,
            store,
            source_root: PathBuf::from(request.cache),
            source_limits: cache_limits,
            receipt,
        });
    }
    retrieve_network(request, context, query, store, cache_limits).await
}

async fn retrieve_network(
    request: ContentFetchNameRequest,
    context: &ControlContext,
    query: NameQuery,
    mut store: ChunkStore,
    cache_limits: CacheLimits,
) -> Result<PreparedDownload, ContentError> {
    let policy = {
        let state = context.state.read().await;
        if !state.roles().client {
            return Err(ContentError::Policy);
        }
        state
            .active_policy(unix_millis())
            .ok_or(ContentError::Policy)?
    };
    Box::pin(
        context
            .routes
            .connect_tcp(&context.config, &context.discovery, &context.helper),
    )
    .await
    .map_err(|_| ContentError::Unavailable)?;
    let control = context
        .routes
        .content_discovery_control()
        .await
        .ok_or(ContentError::Unavailable)?;
    let providers = context
        .discovery
        .discover_content_providers(control, 16)
        .await
        .map_err(|_| ContentError::Unavailable)?;
    if providers.len() > 16 {
        return Err(ContentError::Invalid);
    }
    let selected = timeout(
        METADATA_ROUND_TIMEOUT,
        metadata_round(context, &policy, &query, &providers, &mut store),
    )
    .await
    .map_err(|_| ContentError::Unavailable)??;
    let selected = selected_at_floor(&store, query.publisher(), query.name(), selected)?;
    let verified = query
        .verify_candidate(&selected.signed, now())
        .map_err(|_| ContentError::Unavailable)?;
    if verified.length() > cache_limits.max_bytes
        || verified.chunks().len() > cache_limits.max_entries
    {
        return Err(ContentError::Invalid);
    }
    // Reject the selected metadata before any body retrieval, not only when the
    // completed cache object is subsequently handed to the local CLI consumer.
    consumer_requirements(&request, &verified)?;
    context.content.check_object_policy(&verified)?;
    let (provider_peer_ids, peer_bytes) = tokio::select! {
        biased;
        () = context.content.object_policy.wait_until_withheld(&verified) => return Err(ContentError::Policy),
        result = ContentRuntime::pull_providers(context, &verified, &mut store, &policy, providers) => result?,
    };
    let bytes =
        volparossa_content::reassemble(&verified, &mut [&mut store], now(), &mut std::io::sink())
            .map_err(|_| ContentError::Unavailable)?;
    store
        .remember_named_manifest(
            &selected.signed,
            &VerifyingKey::from_bytes(query.publisher()).map_err(|_| ContentError::Invalid)?,
            now(),
        )
        .map_err(|error| cache_error(&error))?;
    let receipt = ContentReceipt {
        bytes,
        chunks: u32::try_from(verified.chunks().len()).map_err(|_| ContentError::Invalid)?,
        providers_used: u32::try_from(provider_peer_ids.len())
            .map_err(|_| ContentError::Invalid)?,
        provider_peer_ids,
        control_relay_peer_id: control.to_string(),
        peer_bytes,
        ..ContentReceipt::default()
    };
    Ok(PreparedDownload {
        selected,
        query,
        policy: Some(policy),
        store,
        source_root: PathBuf::from(request.cache),
        source_limits: cache_limits,
        receipt,
    })
}

/// The local user supplies publisher/name trust. The agent sends only the original signed
/// envelope, then serves checked chunks and a distinct completion receipt on the same socket.
pub(super) async fn download(
    mut request: ContentFetchNameRequest,
    context: &ControlContext,
    stream: &mut UnixStream,
    request_id: &[u8],
    ready_sent: &mut bool,
) -> Result<(), ContentError> {
    let requested_cache_only = request.cache_only;
    let allow_contribution = request.cache_mode == ContentFetchCacheMode::CallerPath as i32;
    let _request_cache = request_local_cache(&mut request)?;
    let PreparedDownload {
        selected,
        query,
        policy,
        mut store,
        source_root,
        source_limits,
        receipt,
    } = Box::pin(super::cancellation::until_requester_closed(
        stream,
        retrieve(request, context),
    ))
    .await?;
    let verified = &selected.manifest;
    context.content.check_object_policy(verified)?;
    let remaining = verified
        .validity()
        .expires
        .checked_sub(now())
        .filter(|v| *v > 0)
        .ok_or(ContentError::Unavailable)?;
    timeout(Duration::from_secs(remaining.min(30)), async {
        checked_download_access(context, policy.as_ref()).await?;
        query
            .verify_candidate(&selected.signed, now())
            .map_err(|_| ContentError::Unavailable)?;
        *ready_sent = true;
        send_response(
            stream,
            request_id,
            "NAMED_CONTENT_TRANSFER_READY",
            Payload::NamedContentTransferReady(NamedContentTransferReady {
                manifest: selected.signed.encode(),
                cache_only: requested_cache_only,
            }),
        )
        .await?;
        let transfer = serve_peer(
            stream,
            verified,
            &mut store,
            TransferLimits {
                exchange_timeout: Duration::from_secs(5),
                session_timeout: Duration::from_secs(30),
                max_requests: verified.chunks().len().max(1),
                max_bytes: verified.length().max(1),
            },
        );
        let progress = tokio::select! {
            biased;
            () = context.content.object_policy.wait_until_withheld(verified) => return Err(ContentError::Policy),
            result = transfer => result.map_err(|_| ContentError::Unavailable)?,
        };
        if progress.missing != 0
            || progress.bytes != verified.length()
            || progress.chunks != verified.chunks().len()
        {
            return Err(ContentError::Unavailable);
        }
        checked_download_access(context, policy.as_ref()).await?;
        context.content.check_object_policy(verified)?;
        query
            .verify_candidate(&selected.signed, now())
            .map_err(|_| ContentError::Unavailable)?;
        // Neither cache-only nor an explicitly preferred local cache hit may schedule
        // background networking as a side effect of this local retrieval.
        if policy.is_some() && allow_contribution {
            context
                .content
                .contribute_native(
                    selected.signed.clone(),
                    verified.clone(),
                    source_root,
                    source_limits,
                )
                .await;
        }
        send_response(stream, request_id, "CONTENT_OK", Payload::Content(receipt)).await
    })
    .await
    .map_err(|_| ContentError::Unavailable)?
}

async fn send_response(
    stream: &mut UnixStream,
    id: &[u8],
    code: &str,
    payload: Payload,
) -> Result<(), ContentError> {
    write_response(
        stream,
        &ControlResponse {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            request_id: id.to_vec(),
            result: ControlResult::Ok as i32,
            diagnostic_code: code.into(),
            private_storage_remote_detail: None,
            payload: Some(payload),
        },
    )
    .await
    .map_err(|_| ContentError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::os::unix::fs::PermissionsExt as _;
    use volparossa_content::{CacheLimits, Metadata, Publication, Validity, publish};

    fn ephemeral_request() -> ContentFetchNameRequest {
        ContentFetchNameRequest {
            publisher_key: vec![2; 32],
            name: "update-feed".into(),
            limits: Some(volparossa_local_control::ContentCacheLimits {
                quota_bytes: 4096,
                max_entries: 4,
                min_free_bytes: 0,
            }),
            expected_content_type: Some("application/octet-stream".into()),
            max_object_bytes: Some(4096),
            cache_mode: ContentFetchCacheMode::Ephemeral as i32,
            ..ContentFetchNameRequest::default()
        }
    }

    #[test]
    fn explicit_request_cache_is_private_and_removes_its_owned_store_on_drop() {
        let mut request = ephemeral_request();
        let directory = request_local_cache(&mut request).unwrap().unwrap();
        let root = directory.path().to_owned();
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(PathBuf::from(&request.cache), root.join("cache"));
        let store = download_cache(&request.cache, limits(request.limits).unwrap(), false).unwrap();
        assert!(root.join("cache").exists());
        drop(store);
        drop(directory);
        assert!(!root.exists());
        let mut legacy = ContentFetchNameRequest {
            cache: "/owned/cache".into(),
            ..ContentFetchNameRequest::default()
        };
        assert!(request_local_cache(&mut legacy).unwrap().is_none());
        assert_eq!(legacy.cache, "/owned/cache");
        let mut invalid = ContentFetchNameRequest {
            cache: "/caller/cache".into(),
            ..ephemeral_request()
        };
        assert!(matches!(
            request_local_cache(&mut invalid),
            Err(ContentError::Invalid)
        ));
        assert_eq!(invalid.cache, "/caller/cache");
    }

    #[tokio::test]
    async fn request_cache_is_removed_after_requester_eof_and_task_cancellation() {
        use tokio::sync::oneshot;
        for abort in [false, true] {
            let mut request = ephemeral_request();
            let directory = request_local_cache(&mut request).unwrap().unwrap();
            let root = directory.path().to_owned();
            let (client, mut server) = UnixStream::pair().unwrap();
            let (started, running) = oneshot::channel();
            let task = tokio::spawn(async move {
                let _request_cache = directory;
                super::super::cancellation::until_requester_closed(&mut server, async move {
                    let _store = download_cache(&request.cache, limits(request.limits)?, false)?;
                    started.send(()).map_err(|_| ContentError::Unavailable)?;
                    std::future::pending::<Result<(), ContentError>>().await
                })
                .await
            });
            timeout(Duration::from_secs(5), running)
                .await
                .unwrap()
                .unwrap();
            assert!(root.join("cache").exists());
            if abort {
                task.abort();
                assert!(
                    timeout(Duration::from_secs(5), task)
                        .await
                        .unwrap()
                        .unwrap_err()
                        .is_cancelled()
                );
                drop(client);
            } else {
                drop(client);
                assert!(matches!(
                    timeout(Duration::from_secs(5), task)
                        .await
                        .unwrap()
                        .unwrap(),
                    Err(ContentError::Unavailable)
                ));
            }
            assert!(!root.exists());
        }
    }

    fn cache_limits() -> CacheLimits {
        CacheLimits {
            max_bytes: 1024 * 1024,
            max_entries: 16,
            min_free_bytes: 0,
        }
    }

    fn publication(
        key: &SigningKey,
        revision: u64,
        store: &mut ChunkStore,
    ) -> (SignedManifest, VerifiedManifest) {
        let data = b"named public fixture";
        let signed = publish(
            &mut &data[..],
            Publication {
                metadata: Metadata {
                    name: "Exact Name".into(),
                    revision,
                    content_type: "text/plain".into(),
                },
                length: data.len() as u64,
                validity: Validity {
                    created: now(),
                    expires: now() + 600,
                },
            },
            key,
            store,
        )
        .unwrap();
        let manifest = signed.verify(&key.verifying_key(), now()).unwrap();
        (signed, manifest)
    }

    #[test]
    fn named_consumer_checks_bound_the_selected_object_before_body_transfer() {
        let directory = tempfile::tempdir().unwrap();
        let mut source =
            ChunkStore::create(&directory.path().join("source"), cache_limits()).unwrap();
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let (_, manifest) = publication(&key, 1, &mut source);
        let mut request = ContentFetchNameRequest::default();
        assert!(consumer_requirements(&request, &manifest).is_ok());
        request.expected_content_type = Some(manifest.metadata().content_type.clone());
        request.max_object_bytes = Some(manifest.length());
        request.expected_manifest_id = Some(manifest.manifest_id().to_vec());
        assert!(consumer_requirements(&request, &manifest).is_ok());
        request.max_object_bytes = Some(manifest.length() - 1);
        assert!(consumer_requirements(&request, &manifest).is_err());
        request.max_object_bytes = Some(manifest.length());
        request.expected_manifest_id = Some(vec![0; 32]);
        assert!(consumer_requirements(&request, &manifest).is_err());
        request.expected_manifest_id = None;
        request.expected_content_type =
            Some("application/vnd.volparossa.agent-dataset.v1+json".into());
        assert!(consumer_requirements(&request, &manifest).is_err());
    }

    #[test]
    fn preferred_cache_hit_keeps_selection_and_misses_without_substitution() {
        let directory = tempfile::tempdir().unwrap();
        let mut cache =
            ChunkStore::create(&directory.path().join("cache"), cache_limits()).unwrap();
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let (signed, manifest) = publication(&key, 1, &mut cache);
        cache
            .remember_named_manifest(&signed, &key.verifying_key(), now())
            .unwrap();
        let query = NameQuery::new(key.verifying_key().to_bytes(), "Exact Name", 0).unwrap();
        let mut request = ContentFetchNameRequest {
            expected_manifest_id: Some(manifest.manifest_id().to_vec()),
            prefer_cached: true,
            ..ContentFetchNameRequest::default()
        };
        let (selected, receipt) = preferred_selection(&request, &mut cache, &query)
            .unwrap()
            .unwrap();
        assert_eq!(selected.manifest.manifest_id(), manifest.manifest_id());
        assert_eq!(receipt.peer_bytes, 0);
        assert_eq!(receipt.providers_used, 0);
        assert!(receipt.control_relay_peer_id.is_empty());
        request.expected_manifest_id = Some(vec![0; 32]);
        assert!(
            preferred_selection(&request, &mut cache, &query)
                .unwrap()
                .is_none()
        );
        request.expected_manifest_id = None;
        let absent = NameQuery::new(key.verifying_key().to_bytes(), "Other Name", 0).unwrap();
        assert!(
            preferred_selection(&request, &mut cache, &absent)
                .unwrap()
                .is_none()
        );
        request.prefer_cached = false;
        assert!(
            preferred_selection(&request, &mut cache, &query)
                .unwrap()
                .is_none()
        );
        request.prefer_cached = true;
        let (_, higher) = publication(&key, 2, &mut cache);
        cache.observe_name_revision(&higher, now()).unwrap();
        assert!(matches!(
            preferred_selection(&request, &mut cache, &query),
            Err(ContentError::NameRollback)
        ));
    }

    #[tokio::test]
    async fn cache_only_reopens_original_publication_and_delivers_without_network_receipt() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("cache");
        let mut store = ChunkStore::create(&root, cache_limits()).unwrap();
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let (signed, manifest) = publication(&key, 1, &mut store);
        store
            .remember_named_manifest(&signed, &key.verifying_key(), now())
            .unwrap();
        drop(store);
        let mut reopened = ChunkStore::open(&root, cache_limits()).unwrap();
        let query = NameQuery::new(key.verifying_key().to_bytes(), "Exact Name", 1).unwrap();
        let (selected, receipt) = cached_selection(&mut reopened, &query).unwrap();
        assert_eq!(selected.signed.encode(), signed.encode());
        assert_eq!(receipt.bytes, manifest.length());
        assert_eq!(receipt.peer_bytes, 0);
        assert_eq!(receipt.providers_used, 0);
        assert!(receipt.provider_peer_ids.is_empty());
        assert!(receipt.control_relay_peer_id.is_empty());
        assert!(!receipt.origin_authenticated);
        assert_eq!(receipt.origin_body_bytes, 0);
        assert_eq!(receipt.origin_range_requests, 0);

        // Exercise the same chunk protocol used for local Ready, with no network objects.
        let (mut sender, mut receiver) = tokio::io::duplex(128);
        let mut output = Vec::new();
        let (sent, downloaded) = tokio::join!(
            serve_peer(
                &mut sender,
                &selected.manifest,
                &mut reopened,
                TransferLimits::default()
            ),
            volparossa_content::transfer::pull_to_writer(
                &mut receiver,
                &selected.manifest,
                &mut output,
                TransferLimits::default(),
            ),
        );
        assert_eq!(sent.unwrap().bytes, manifest.length());
        assert_eq!(downloaded.unwrap().bytes, manifest.length());
        assert_eq!(output, b"named public fixture");

        let mut incomplete =
            ChunkStore::create(&directory.path().join("metadata-only"), cache_limits()).unwrap();
        incomplete
            .remember_named_manifest(&signed, &key.verifying_key(), now())
            .unwrap();
        assert!(matches!(
            cached_selection(&mut incomplete, &query),
            Err(ContentError::Unavailable)
        ));
        let (_, higher) = publication(&key, 2, &mut reopened);
        reopened.observe_name_revision(&higher, now()).unwrap();
        assert!(matches!(
            cached_selection(&mut reopened, &query),
            Err(ContentError::NameRollback)
        ));
    }

    #[test]
    fn named_round_keeps_highest_before_bytes_and_refuses_rollback_after_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("cache");
        let mut cache = ChunkStore::create(&root, cache_limits()).unwrap();
        let mut source =
            ChunkStore::create(&directory.path().join("source"), cache_limits()).unwrap();
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let (older, old) = publication(&key, 1, &mut source);
        let (newer, new) = publication(&key, 2, &mut source);
        let mut selected = None;
        observe(&mut cache, &mut selected, &newer, &new).unwrap();
        observe(&mut cache, &mut selected, &older, &old).unwrap();
        let best = selected_at_floor(
            &cache,
            key.verifying_key().as_bytes(),
            "Exact Name",
            selected,
        )
        .unwrap();
        assert_eq!(best.manifest.manifest_id(), new.manifest_id());
        assert_eq!(
            cache.usage().bytes,
            0,
            "metadata observation precedes any content transfer"
        );
        drop(cache);
        let mut reopened = ChunkStore::open(&root, cache_limits()).unwrap();
        let mut selected = None;
        observe(&mut reopened, &mut selected, &older, &old).unwrap();
        assert!(matches!(
            selected_at_floor(
                &reopened,
                key.verifying_key().as_bytes(),
                "Exact Name",
                selected
            ),
            Err(ContentError::NameRollback)
        ));
    }

    #[test]
    fn named_round_conflict_is_durable_until_a_higher_verified_revision() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("cache");
        let mut cache = ChunkStore::create(&root, cache_limits()).unwrap();
        let mut source =
            ChunkStore::create(&directory.path().join("source"), cache_limits()).unwrap();
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let (left, first) = publication(&key, 1, &mut source);
        let (right, second) = publication(&key, 1, &mut source);
        assert_ne!(first.manifest_id(), second.manifest_id());
        let mut selected = None;
        observe(&mut cache, &mut selected, &left, &first).unwrap();
        observe(&mut cache, &mut selected, &right, &second).unwrap();
        assert!(matches!(
            selected_at_floor(
                &cache,
                key.verifying_key().as_bytes(),
                "Exact Name",
                selected
            ),
            Err(ContentError::NameConflict)
        ));
        drop(cache);
        let mut cache = ChunkStore::open(&root, cache_limits()).unwrap();
        assert!(
            cache
                .name_revision_floor(key.verifying_key().as_bytes(), "Exact Name")
                .unwrap()
                .unwrap()
                .conflicted()
        );
        let (newer, new) = publication(&key, 2, &mut source);
        let mut selected = None;
        observe(&mut cache, &mut selected, &newer, &new).unwrap();
        assert_eq!(
            selected_at_floor(
                &cache,
                key.verifying_key().as_bytes(),
                "Exact Name",
                selected
            )
            .unwrap()
            .manifest
            .manifest_id(),
            new.manifest_id()
        );
    }
}
