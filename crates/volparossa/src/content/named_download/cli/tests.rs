use clap::Parser as _;
use ed25519_dalek::SigningKey;
use tokio::time::{Duration, timeout};
use tokio::{io::AsyncReadExt as _, net::UnixListener};
use volparossa_content::{
    CacheLimits, ChunkStore, Metadata, Publication, SignedManifest, Validity,
    transfer::{TransferLimits, serve_peer},
};
use volparossa_local_control::{
    CONTROL_PROTOCOL_VERSION, ContentFetchCacheMode, ContentReceipt, ControlResponse,
    ControlResult, NamedContentTransferReady, control_request::Operation,
    control_response::Payload, read_request, write_response,
};

use super::*;
use crate::content::{Command, now_seconds};

fn parse(extra: &[&str]) -> Result<Options, clap::Error> {
    parse_mode(extra, Some("agent-cache"))
}

fn parse_mode(extra: &[&str], cache: Option<&str>) -> Result<Options, clap::Error> {
    let key = hex::encode(SigningKey::from_bytes(&[39; 32]).verifying_key().as_bytes());
    let mut base = vec![
        "volparossa",
        "content",
        "fetch-name",
        "--publisher-key",
        &key,
        "--name",
        "public-update",
        "--local-output",
        "update.bin",
    ];
    if let Some(cache) = cache {
        base.extend(["--cache", cache]);
    }
    let parsed = crate::Cli::try_parse_from(base.into_iter().chain(extra.iter().copied()))?;
    let crate::CliCommand::Content { command } = parsed.command else {
        panic!("expected content command");
    };
    let Command::FetchName(options) = *command else {
        panic!("expected named fetch command");
    };
    Ok(options)
}

#[test]
fn named_fetch_requires_both_bounds_and_rejects_invalid_values() {
    for args in [
        vec!["--expected-content-type", "application/octet-stream"],
        vec!["--max-object-bytes", "1"],
    ] {
        assert!(parse(&args).is_err(), "{args:?}");
    }
    let long = "a".repeat(129);
    for content_type in ["", "text/ plain", "text/é", "text/plain\n", &long] {
        assert!(
            parse(&[
                "--expected-content-type",
                content_type,
                "--max-object-bytes",
                "1"
            ])
            .is_err(),
            "{content_type:?}"
        );
    }
    for limit in ["0", "268435457"] {
        assert!(
            parse(&[
                "--expected-content-type",
                "text/plain",
                "--max-object-bytes",
                limit
            ])
            .is_err(),
            "{limit}"
        );
    }
}

#[test]
fn named_fetch_accepts_original_command_and_signed_metadata_boundaries() {
    let original = parse(&[]).unwrap();
    assert!(original.expected_content_type.is_none() && original.max_object_bytes.is_none());
    let maximum = "a".repeat(128);
    let options = parse(&[
        "--expected-content-type",
        &maximum,
        "--max-object-bytes",
        "268435456",
    ])
    .unwrap();
    assert_eq!(
        options.expected_content_type.as_deref(),
        Some(maximum.as_str())
    );
    assert_eq!(options.max_object_bytes, Some(MAX_OBJECT_BYTES));
}

#[test]
fn ephemeral_named_cli_requires_bounds_and_excludes_retained_cache_modes() {
    assert!(parse_mode(&[], None).is_err());
    assert!(parse_mode(&["--ephemeral-cache"], None).is_err());
    let args = [
        "--ephemeral-cache",
        "--expected-content-type",
        "application/octet-stream",
        "--max-object-bytes",
        "22",
        "--quota-bytes",
        "22",
    ];
    let options = parse_mode(&args, None).unwrap();
    assert!(options.query.ephemeral_cache && options.query.cache.is_none());
    assert_eq!(options.query.limits.max_entries, 4096);
    for conflicting in [
        vec!["--cache", "retained"],
        vec!["--reuse-cache"],
        vec!["--cache-only"],
    ] {
        let mut invalid = args.to_vec();
        invalid.extend(conflicting);
        assert!(parse_mode(&invalid, None).is_err(), "{invalid:?}");
    }
}

struct Fixture {
    root: tempfile::TempDir,
    store: ChunkStore,
    signed: SignedManifest,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut store = ChunkStore::create(
            &root.path().join("published"),
            CacheLimits {
                max_bytes: 4096,
                max_entries: 4,
                min_free_bytes: 0,
            },
        )
        .unwrap();
        let now = now_seconds().unwrap();
        let signed = volparossa_content::publish(
            &mut b"synthetic update bytes".as_slice(),
            Publication {
                metadata: Metadata {
                    name: "public-update".into(),
                    revision: 1,
                    content_type: "application/octet-stream".into(),
                },
                length: 22,
                validity: Validity {
                    created: now,
                    expires: now + 60,
                },
            },
            &SigningKey::from_bytes(&[39; 32]),
            &mut store,
        )
        .unwrap();
        Self {
            root,
            store,
            signed,
        }
    }

    async fn serve(&mut self, listener: &UnixListener, bounds: (&str, u64, bool), ephemeral: bool) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await.unwrap();
        let Some(Operation::ContentFetchName(query)) = request.operation else {
            panic!("expected named fetch RPC");
        };
        assert_eq!(query.expected_content_type.as_deref(), Some(bounds.0));
        assert_eq!(query.max_object_bytes, Some(bounds.1));
        assert!(!query.prefer_cached && !query.cache_only);
        assert_eq!(
            ContentFetchCacheMode::try_from(query.cache_mode).unwrap(),
            if ephemeral {
                ContentFetchCacheMode::Ephemeral
            } else {
                ContentFetchCacheMode::CallerPath
            }
        );
        if ephemeral {
            assert!(query.cache.is_empty());
        }
        let response = |code: &str, payload| ControlResponse {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            request_id: request.request_id.clone(),
            result: ControlResult::Ok as i32,
            diagnostic_code: code.into(),
            private_storage_remote_detail: None,
            payload: Some(payload),
        };
        write_response(
            &mut stream,
            &response(
                "NAMED_CONTENT_TRANSFER_READY",
                Payload::NamedContentTransferReady(NamedContentTransferReady {
                    manifest: self.signed.encode(),
                    cache_only: false,
                }),
            ),
        )
        .await
        .unwrap();
        if !bounds.2 {
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            return;
        }
        let key = SigningKey::from_bytes(&[39; 32]).verifying_key();
        let manifest = self.signed.verify(&key, now_seconds().unwrap()).unwrap();
        let progress = serve_peer(
            &mut stream,
            &manifest,
            &mut self.store,
            TransferLimits::default(),
        )
        .await
        .unwrap();
        write_response(
            &mut stream,
            &response(
                "CONTENT_OK",
                Payload::Content(ContentReceipt {
                    bytes: progress.bytes,
                    chunks: u32::try_from(progress.chunks).unwrap(),
                    ..ContentReceipt::default()
                }),
            ),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn named_fetch_checks_signed_bounds_before_body_or_output_and_delivers_matching_bytes() {
    for (content_type, maximum_bytes, accepted) in [
        ("application/octet-stream", 22, true),
        ("text/plain", 22, false),
        ("application/octet-stream", 21, false),
    ] {
        let mut fixture = Fixture::new();
        let mut options = parse(&[
            "--expected-content-type",
            content_type,
            "--max-object-bytes",
            &maximum_bytes.to_string(),
        ])
        .unwrap();
        options.query.local_output = fixture.root.path().join("received.bin");
        options.query.cache = Some(fixture.root.path().join("agent-cache"));
        let socket = fixture.root.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let trial = async {
            let (result, ()) = tokio::join!(
                run(&options, &socket),
                fixture.serve(&listener, (content_type, maximum_bytes, accepted), false),
            );
            assert_eq!(result.is_ok(), accepted, "{content_type} {maximum_bytes}");
        };
        timeout(Duration::from_secs(3), trial).await.unwrap();
        if accepted {
            assert_eq!(
                std::fs::read(&options.query.local_output).unwrap(),
                b"synthetic update bytes"
            );
        } else {
            assert!(!options.query.local_output.exists());
        }
    }
}

#[tokio::test]
async fn ephemeral_named_cli_streams_verified_bytes_without_sending_a_user_cache_path() {
    let mut fixture = Fixture::new();
    let mut options = parse_mode(
        &[
            "--ephemeral-cache",
            "--expected-content-type",
            "application/octet-stream",
            "--max-object-bytes",
            "22",
            "--quota-bytes",
            "22",
        ],
        None,
    )
    .unwrap();
    options.query.local_output = fixture.root.path().join("received.bin");
    let socket = fixture.root.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    timeout(Duration::from_secs(3), async {
        let (result, ()) = tokio::join!(
            run(&options, &socket),
            fixture.serve(&listener, ("application/octet-stream", 22, true), true),
        );
        result.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(&options.query.local_output).unwrap(),
        b"synthetic update bytes"
    );
}
