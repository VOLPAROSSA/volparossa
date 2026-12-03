//! Strict local control protocol shared by `volparossa` and `volparossa-agent`.
//!
//! Frames are fixed-version Protocol Buffers with an unsigned big-endian
//! length prefix. Every variable-size field is checked after a bounded read and
//! before use. This socket is never a privileged command channel; privileged
//! network operations use the narrower `volparossa-routing` protocol.

#![forbid(unsafe_code)]

mod browser_gateway;
pub mod compute;
pub mod dps;
pub use browser_gateway::{BrowserGatewayGrantRequest, BrowserGatewayGranted};
mod compute_control;
mod content;
pub use compute_control::{
    ComputeAttachRequest, ComputeDiscoverRequest, ComputeDiscovered, ComputeDiscoveredProvider,
    ComputeReady, ComputeRemoteRequest, ComputeTranscript,
};
mod custody;
pub mod fixture_correlation;
mod mailbox;
mod private_storage;
mod private_storage_detail;
mod private_storage_outcome;
mod provider_activity;
mod quote;
pub use content::{
    ContentCacheLimits, ContentExportRequest, ContentFetchCacheMode, ContentFetchNameRequest,
    ContentFetchRequest, ContentImportRequest, ContentLocalFetchNameRequest,
    ContentPolicyApplyRequest, ContentPolicyOutcome, ContentPolicyReceipt, ContentReceipt,
    ContentReplicationConfig, ContentServeRequest, ContentTransferReady, HttpsContentFetchRequest,
    HttpsContentTransferReady, HttpsSourceStrategy, NamedContentTransferReady,
};
pub use custody::{
    ContentCustodyDiscoverRequest, ContentCustodyDiscovered, ContentCustodyProvider,
    ContentCustodyReady, ContentCustodyRequest,
};
pub use fixture_correlation::{
    StorageFixtureAcquireFailure, StorageFixtureAcquireSummary, StorageFixtureCorrelationAction,
    StorageFixtureCorrelationPhase, StorageFixtureCorrelationRecord,
    StorageFixtureCorrelationRequest, StorageFixtureCorrelationResponse,
    StorageFixtureCorrelationRole, StorageFixtureCorrelationState,
    StorageFixtureCorrelationTerminal, StorageFixtureHelperDiagnostic, StorageFixtureOperation,
    StorageFixtureProviderStage, StorageFixtureRequestObservation, StorageFixtureReserveTiming,
    StorageFixtureTarget, StorageFixtureWorkerState,
};
pub use mailbox::{MailboxReady, MailboxRemoteRequest, MailboxServeRequest};
pub use private_storage::{
    PrivateStorageAdmission, PrivateStorageAdmissionRequest, PrivateStorageGrant,
    PrivateStorageGrantRequest, PrivateStorageMaintenanceReady, PrivateStorageMaintenanceRequest,
    PrivateStorageReady, PrivateStorageRemoteRequest, PrivateStorageServeRequest,
};
pub use private_storage_detail::{
    PrivateStorageChallengeDetail, PrivateStorageChallengePhase, PrivateStorageChallengeReadDetail,
    PrivateStorageChallengeReadOutcome, PrivateStorageChallengeReadStep,
    PrivateStorageDeadlineScope, PrivateStorageElapsedBucket, PrivateStorageFlowAcquireDetail,
    PrivateStorageFlowAcquireFailure, PrivateStorageFlowAcquireReason,
    PrivateStorageFlowAcquireStage, PrivateStorageRemoteDetail, PrivateStorageRemoteStage,
    PrivateStorageStreamFailure, PrivateStorageTlsFailure,
};
pub use private_storage_outcome::{
    PrivateStorageAppendTiming, PrivateStorageOutcome, PrivateStorageOutcomeCategory,
    PrivateStorageOutcomeDeadline, PrivateStorageOutcomePhase, PrivateStorageOutcomeRequest,
    PrivateStorageOutcomeStatus, PrivateStorageTlsCloseFailure,
};
pub use provider_activity::{
    ContentProviderActivity, MAX_PROVIDER_SESSIONS, ProviderActivityElapsedBucket,
    ProviderActivityGroup, ProviderActivityStage, ProviderActivityState,
};
pub use quote::{QuoteAttachRequest, QuoteReady, QuoteRemoteRequest};

use prost::Message;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Local control protocol version implemented by v1.
pub const CONTROL_PROTOCOL_VERSION: u32 = 2;
/// Maximum complete local control payload.
pub const MAX_CONTROL_FRAME: usize = 256 * 1024;
/// Maximum list entries returned in one response.
pub const MAX_LIST_ITEMS: usize = 4_096;
/// Maximum length of a public peer ID.
pub const MAX_PEER_ID_BYTES: usize = 128;
/// Maximum length of a stable diagnostic or log code.
pub const MAX_CODE_BYTES: usize = 96;

/// Request sent by the user-facing CLI.
#[derive(Clone, PartialEq, Message)]
pub struct ControlRequest {
    /// Exact protocol version.
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    /// Random 16-byte correlation identifier.
    #[prost(bytes = "vec", tag = "2")]
    pub request_id: Vec<u8>,
    /// One allowlisted operation.
    /// Fields 46 through 49 belong to retained Storage APIs; DPS uses field 64.
    #[prost(
        oneof = "control_request::Operation",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 64"
    )]
    pub operation: Option<control_request::Operation>,
}

/// Request operations.
pub mod control_request {
    use prost::Oneof;

    use super::{
        BrowserGatewayGrantRequest, ComputeAttachRequest, ComputeDiscoverRequest,
        ComputeRemoteRequest, ConnectRequest, ContentCustodyDiscoverRequest, ContentCustodyRequest,
        ContentExportRequest, ContentFetchNameRequest, ContentFetchRequest, ContentImportRequest,
        ContentLocalFetchNameRequest, ContentPolicyApplyRequest, ContentServeRequest, Empty,
        HttpsContentFetchRequest, LogQuery, MailboxRemoteRequest, MailboxServeRequest,
        PrivateStorageAdmissionRequest, PrivateStorageGrantRequest,
        PrivateStorageMaintenanceRequest, PrivateStorageOutcomeRequest,
        PrivateStorageRemoteRequest, PrivateStorageServeRequest, QuoteAttachRequest,
        QuoteRemoteRequest, RoleChange, StorageFixtureCorrelationRequest, dps::DpsAssessRequest,
    };

    /// Exactly one supported CLI-to-agent operation.
    #[derive(Clone, PartialEq, Oneof)]
    pub enum Operation {
        /// Return a compact health snapshot.
        #[prost(message, tag = "10")]
        Status(Empty),
        /// Establish route contexts according to current policy.
        #[prost(message, tag = "11")]
        Connect(ConnectRequest),
        /// Drain and remove all route contexts.
        #[prost(message, tag = "12")]
        Disconnect(Empty),
        /// List locally known public peers.
        #[prost(message, tag = "13")]
        Peers(Empty),
        /// List selected paths.
        #[prost(message, tag = "14")]
        Paths(Empty),
        /// List ephemeral sessions.
        #[prost(message, tag = "15")]
        Sessions(Empty),
        /// Return active policy metadata.
        #[prost(message, tag = "16")]
        PolicyStatus(Empty),
        /// Enable or disable a service role.
        #[prost(message, tag = "17")]
        SetRole(RoleChange),
        /// Return role state.
        #[prost(message, tag = "18")]
        Roles(Empty),
        /// Return a bounded recent in-memory log window.
        #[prost(message, tag = "19")]
        Logs(LogQuery),
        /// Explicitly register a native publication and enable its unprivileged provider service.
        #[prost(message, tag = "20")]
        ContentServe(ContentServeRequest),
        /// Discover providers and fetch one exact publication over protected MPTCP.
        #[prost(message, tag = "21")]
        ContentFetch(ContentFetchRequest),
        /// Withdraw and stop the local content listener without deleting cache data.
        #[prost(message, tag = "22")]
        ContentStop(Empty),
        /// Inspect explicit content service and current route control without network I/O.
        #[prost(message, tag = "23")]
        ContentStatus(Empty),
        /// Authenticate origin metadata and retrieve peer chunks with protected origin fallback.
        #[prost(message, tag = "24")]
        ContentFetchHttps(HttpsContentFetchRequest),
        /// Upgrade this same protected local socket for explicit ciphertext import.
        #[prost(message, tag = "25")]
        ContentImport(ContentImportRequest),
        /// Upgrade this same protected local socket for explicit ciphertext export.
        #[prost(message, tag = "26")]
        ContentExport(ContentExportRequest),
        /// Fresh HTTPS retrieval followed by same-socket delivery; output must be empty.
        #[prost(message, tag = "27")]
        ContentDownloadHttps(HttpsContentFetchRequest),
        /// Resolve a trusted native publisher/name and deliver on this same local socket.
        #[prost(message, tag = "28")]
        ContentFetchName(ContentFetchNameRequest),
        /// Resolve and deliver from the configured local public contribution registry only.
        #[prost(message, tag = "36")]
        ContentLocalFetchName(ContentLocalFetchNameRequest),
        /// Explicitly start a durable mailbox provider using an owned cache.
        #[prost(message, tag = "29")]
        MailboxServe(MailboxServeRequest),
        /// Bridge one invitation-scoped signed operation on this same local socket.
        #[prost(message, tag = "30")]
        MailboxRemote(MailboxRemoteRequest),
        /// Bridge one publisher-authorized public deposit/inspection on this same socket.
        #[prost(message, tag = "31")]
        ContentCustody(ContentCustodyRequest),
        /// Background public-custody candidates through the existing protected discovery route.
        #[prost(message, tag = "37")]
        ContentCustodyDiscover(ContentCustodyDiscoverRequest),
        /// Attach an explicitly enabled local inference broker to the protected provider.
        #[prost(message, tag = "32")]
        ComputeAttach(ComputeAttachRequest),
        /// Upgrade this same local connection for one signed protected peer job RPC.
        #[prost(message, tag = "33")]
        ComputeRemote(ComputeRemoteRequest),
        /// Discover a bounded compatible pool through protected, content-free eligibility RPCs.
        #[prost(message, tag = "34")]
        ComputeDiscover(ComputeDiscoverRequest),
        /// Durably apply an exact-object decision verified under the current configured quorum.
        #[prost(message, tag = "35")]
        ContentPolicyApply(ContentPolicyApplyRequest),
        /// Attach an explicit owner-only private store to the protected provider service.
        #[prost(message, tag = "38")]
        PrivateStorageServe(PrivateStorageServeRequest),
        /// Issue one operator-authorized provider grant to a known application public key.
        #[prost(message, tag = "39")]
        PrivateStorageGrant(PrivateStorageGrantRequest),
        /// Upgrade this same socket for one provider-granted owner-signed custody operation.
        #[prost(message, tag = "40")]
        PrivateStorageRemote(PrivateStorageRemoteRequest),
        /// Inspect or explicitly change only the attached local provider's admission target.
        #[prost(message, tag = "41")]
        PrivateStorageAdmission(PrivateStorageAdmissionRequest),
        /// Delegate only one finite app-scoped TCP gateway, never admin socket authority.
        #[prost(message, tag = "42")]
        BrowserGatewayGrant(BrowserGatewayGrantRequest),
        /// Explicitly authorize a finite exact-requester guest quote attachment.
        #[prost(message, tag = "43")]
        QuoteAttach(QuoteAttachRequest),
        /// Cancel the current quote attachment without changing the compute broker.
        #[prost(message, tag = "44")]
        QuoteDetach(Empty),
        /// Upgrade this exact socket for one distinct protected quote exchange.
        #[prost(message, tag = "45")]
        QuoteRemote(QuoteRemoteRequest),
        /// Request one supervised owner-private maintenance turn, retaining this connection.
        /// Tag 43 from the unmerged storage candidate is not a compatibility alias.
        #[prost(message, tag = "46")]
        PrivateStorageMaintenance(PrivateStorageMaintenanceRequest),
        /// Consume this Unix caller's bounded observation after a failed stream handoff.
        #[prost(message, tag = "47")]
        PrivateStorageOutcome(PrivateStorageOutcomeRequest),
        /// Read only finite aggregate provider stages on the protected local socket.
        #[prost(message, tag = "48")]
        ContentProviderActivity(Empty),
        /// Private development-fixture correlation, additionally gated by the agent.
        #[prost(message, tag = "49")]
        StorageFixtureCorrelation(StorageFixtureCorrelationRequest),
        /// Assess explicit local positioning claims without collecting or retaining them.
        #[prost(message, tag = "64")]
        DpsAssess(DpsAssessRequest),
    }
}

/// Empty operation payload.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct Empty {}

/// Explicit transport requested for a new client route.
///
/// The optional field keeps decoding older empty Connect messages deterministic; current clients
/// always send a value so multipath and single-path route evidence cannot be confused.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct ConnectRequest {
    /// Requested product transport, or absent for the legacy configured-profile selection.
    #[prost(enumeration = "SessionTransport", optional, tag = "1")]
    pub transport: Option<i32>,
}

/// Node role subject to agent-side participation prerequisites and restart requirements.
#[derive(Clone, Copy, Debug, Eq, PartialEq, prost::Enumeration)]
#[repr(i32)]
pub enum NodeRole {
    /// Local client role; production use requires relay and exit contribution.
    Client = 0,
    /// Relay forwarding role.
    Relay = 1,
    /// Policy-enforcing exit role.
    Exit = 2,
}

/// A typed role update.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct RoleChange {
    /// Role to update.
    #[prost(enumeration = "NodeRole", tag = "1")]
    pub role: i32,
    /// Desired state.
    #[prost(bool, tag = "2")]
    pub enabled: bool,
}

/// Query for recent privacy-safe log records.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct LogQuery {
    /// Maximum number of records, 1 through 1,000.
    #[prost(uint32, tag = "1")]
    pub maximum_records: u32,
}

/// Overall result category.
#[derive(Clone, Copy, Debug, Eq, PartialEq, prost::Enumeration)]
#[repr(i32)]
pub enum ControlResult {
    /// The operation succeeded.
    Ok = 0,
    /// Request syntax or semantics were invalid.
    InvalidRequest = 1,
    /// Operation cannot run in the current lifecycle state.
    InvalidState = 2,
    /// Active policy rejected or prevented the operation.
    Policy = 3,
    /// Privileged helper was unavailable or rejected an operation.
    Helper = 4,
    /// An internal resource was unavailable.
    Unavailable = 5,
}

/// Response returned by the agent.
#[derive(Clone, PartialEq, Message)]
pub struct ControlResponse {
    /// Exact protocol version.
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    /// Exact echoed request ID.
    #[prost(bytes = "vec", tag = "2")]
    pub request_id: Vec<u8>,
    /// Stable result category.
    #[prost(enumeration = "ControlResult", tag = "3")]
    pub result: i32,
    /// Stable diagnostic code, never an arbitrary upstream error string.
    #[prost(string, tag = "4")]
    pub diagnostic_code: String,
    /// Optional closed observation, only on a failed initial private-storage Ack.
    #[prost(message, optional, tag = "5")]
    pub private_storage_remote_detail: Option<PrivateStorageRemoteDetail>,
    /// Typed response body.
    /// Fields 34 through 37 belong to retained Storage APIs; DPS uses field 64.
    #[prost(
        oneof = "control_response::Payload",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 64"
    )]
    pub payload: Option<control_response::Payload>,
}

/// Response payloads.
pub mod control_response {
    use prost::Oneof;

    use super::{
        BrowserGatewayGranted, ComputeDiscovered, ComputeReady, ComputeTranscript,
        ContentCustodyDiscovered, ContentCustodyReady, ContentPolicyReceipt,
        ContentProviderActivity, ContentReceipt, ContentTransferReady, Empty,
        HttpsContentTransferReady, LogList, MailboxReady, NamedContentTransferReady, PathList,
        PeerList, PolicySnapshot, PrivateStorageAdmission, PrivateStorageGrant,
        PrivateStorageMaintenanceReady, PrivateStorageOutcome, PrivateStorageReady, QuoteReady,
        RoleSnapshot, SessionList, StatusSnapshot, StorageFixtureCorrelationResponse,
        dps::DpsAssessment,
    };

    /// Exactly one response body.
    #[derive(Clone, PartialEq, Oneof)]
    pub enum Payload {
        /// Generic acknowledgement.
        #[prost(message, tag = "10")]
        Ack(Empty),
        /// Agent health and connection state.
        #[prost(message, tag = "11")]
        Status(StatusSnapshot),
        /// Known peers.
        #[prost(message, tag = "12")]
        Peers(PeerList),
        /// Route paths.
        #[prost(message, tag = "13")]
        Paths(PathList),
        /// Sessions.
        #[prost(message, tag = "14")]
        Sessions(SessionList),
        /// Active policy metadata.
        #[prost(message, tag = "15")]
        Policy(PolicySnapshot),
        /// Role state.
        #[prost(message, tag = "16")]
        Roles(RoleSnapshot),
        /// Recent in-memory privacy-safe logs.
        #[prost(message, tag = "17")]
        Logs(LogList),
        /// Successful explicit native-content work.
        #[prost(message, tag = "18")]
        Content(ContentReceipt),
        /// Validated scope for a following bounded same-socket chunk exchange; not success.
        #[prost(message, tag = "19")]
        ContentTransferReady(ContentTransferReady),
        /// Ephemeral local HTTPS authority for this connection's following chunk exchange.
        #[prost(message, tag = "20")]
        HttpsContentTransferReady(HttpsContentTransferReady),
        /// Original native signed envelope for the exact correlated publisher/name request.
        #[prost(message, tag = "21")]
        NamedContentTransferReady(NamedContentTransferReady),
        /// Original signed provider challenge, never a completed mailbox operation.
        #[prost(message, tag = "22")]
        MailboxReady(MailboxReady),
        /// Original signed provider challenge, not a completed public custody operation.
        #[prost(message, tag = "23")]
        ContentCustodyReady(ContentCustodyReady),
        /// Same-socket compute request readiness, never a completed task.
        #[prost(message, tag = "24")]
        ComputeReady(ComputeReady),
        /// Compatible capacity observations, not reservations or execution receipts.
        #[prost(message, tag = "25")]
        ComputeDiscovered(ComputeDiscovered),
        /// Opt-in original signed Poll transcript after protected route and policy closure.
        #[prost(message, tag = "26")]
        ComputeTranscript(ComputeTranscript),
        /// Durable and live application of one original threshold-signed object decision.
        #[prost(message, tag = "27")]
        ContentPolicy(ContentPolicyReceipt),
        /// Authenticated current hints, not reservations or retention promises.
        #[prost(message, tag = "28")]
        ContentCustodyDiscovered(ContentCustodyDiscovered),
        /// Original connection-bound challenge, not a successful private storage operation.
        #[prost(message, tag = "29")]
        PrivateStorageReady(PrivateStorageReady),
        /// Explicit node-signed custody capability, not measured available storage.
        #[prost(message, tag = "30")]
        PrivateStorageGrant(PrivateStorageGrant),
        /// Exact local retained payload and pending drain, not remote contribution credit.
        #[prost(message, tag = "31")]
        PrivateStorageAdmission(PrivateStorageAdmission),
        /// Secret single-use delegation, delivered only to the existing operator boundary.
        #[prost(message, tag = "32")]
        BrowserGatewayGranted(BrowserGatewayGranted),
        /// Route, TLS and signed quote challenge are ready; no quote or admission yet.
        #[prost(message, tag = "33")]
        QuoteReady(QuoteReady),
        /// Connection-owned background resource allowance, not signing or custody authority.
        /// Tag 33 from the unmerged storage candidate is not a compatibility alias.
        #[prost(message, tag = "34")]
        PrivateStorageMaintenanceReady(PrivateStorageMaintenanceReady),
        /// Local failure observation only; not a signed provider custody receipt.
        #[prost(message, tag = "35")]
        PrivateStorageOutcome(PrivateStorageOutcome),
        /// Local aggregate activity, never storage acceptance or causal attribution.
        #[prost(message, tag = "36")]
        ContentProviderActivity(ContentProviderActivity),
        /// Private fixture snapshot, not a custody or acceptance receipt.
        #[prost(message, tag = "37")]
        StorageFixtureCorrelation(StorageFixtureCorrelationResponse),
        /// Stateless input consistency and explicit positioning quality limitations.
        #[prost(message, tag = "64")]
        DpsAssessment(DpsAssessment),
    }
}

/// Compact agent status.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct StatusSnapshot {
    /// Whether at least one usable route context is active.
    #[prost(bool, tag = "1")]
    pub connected: bool,
    /// Number of connected libp2p peers.
    #[prost(uint32, tag = "2")]
    pub active_peers: u32,
    /// Number of usable candidates.
    #[prost(uint32, tag = "3")]
    pub candidate_pool: u32,
    /// Number of active route contexts.
    #[prost(uint32, tag = "4")]
    pub active_contexts: u32,
    /// Number of data-carrying MPTCP subflows.
    #[prost(uint32, tag = "5")]
    pub mptcp_subflows: u32,
    /// Number of data-carrying outer MPQUIC paths.
    #[prost(uint32, tag = "6")]
    pub mpquic_paths: u32,
}

/// Reachability derived from local observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, prost::Enumeration)]
#[repr(i32)]
pub enum Reachability {
    /// No observation yet.
    Unknown = 0,
    /// Recently reachable directly.
    Direct = 1,
    /// Reachable only through control-plane circuit relay.
    RelayedControl = 2,
    /// Recently unreachable.
    Unreachable = 3,
}

/// Public peer metadata safe for local display.
#[derive(Clone, PartialEq, Message)]
pub struct PeerSummary {
    /// libp2p Peer ID.
    #[prost(string, tag = "1")]
    pub peer_id: String,
    /// Bit zero client, bit one relay, bit two exit.
    #[prost(uint32, tag = "2")]
    pub role_bits: u32,
    /// Locally observed reachability.
    #[prost(enumeration = "Reachability", tag = "3")]
    pub reachability: i32,
    /// Monotonic advertisement sequence.
    #[prost(uint64, tag = "4")]
    pub advertisement_sequence: u64,
}

/// Bounded peer response.
#[derive(Clone, PartialEq, Message)]
pub struct PeerList {
    /// Known peers.
    #[prost(message, repeated, tag = "1")]
    pub peers: Vec<PeerSummary>,
}

/// Route-local path state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, prost::Enumeration)]
#[repr(i32)]
pub enum PathState {
    /// Reachability not yet proven.
    Cold = 0,
    /// Both legs reachable.
    Reachable = 1,
    /// Ready but not scheduled.
    Warm = 2,
    /// Carries user data.
    Active = 3,
    /// Warm failover path.
    Backup = 4,
    /// Still usable but below quality bounds.
    Degraded = 5,
    /// Unusable and pending cleanup.
    Dead = 6,
}

/// One selected client-relay-exit path.
#[derive(Clone, PartialEq, Message)]
pub struct PathSummary {
    /// Random route-context ID, always 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub route_context_id: Vec<u8>,
    /// Route-local path number, 1 through 8.
    #[prost(uint32, tag = "2")]
    pub path_id: u32,
    /// Relay Peer ID.
    #[prost(string, tag = "3")]
    pub relay_peer_id: String,
    /// Exit Peer ID.
    #[prost(string, tag = "4")]
    pub exit_peer_id: String,
    /// Current lifecycle state.
    #[prost(enumeration = "PathState", tag = "5")]
    pub state: i32,
    /// Smoothed complete-path RTT in microseconds.
    #[prost(uint64, tag = "6")]
    pub smoothed_rtt_micros: u64,
    /// Bytes carried in this context without durable destination metadata.
    #[prost(uint64, tag = "7")]
    pub user_bytes: u64,
    /// Cumulative acknowledged native QUIC packet bytes, not unique inner application bytes.
    /// Zero for paths without this native transport measurement (including warm paths).
    #[prost(uint64, tag = "8")]
    pub acked_transport_bytes: u64,
}

/// Bounded path response.
#[derive(Clone, PartialEq, Message)]
pub struct PathList {
    /// Selected paths.
    #[prost(message, repeated, tag = "1")]
    pub paths: Vec<PathSummary>,
}

/// Session transport class.
#[derive(Clone, Copy, Debug, Eq, PartialEq, prost::Enumeration)]
#[repr(i32)]
pub enum SessionTransport {
    /// MPTCP-backed streaming proxy.
    Mptcp = 0,
    /// One-relay QUIC DATAGRAM association.
    SinglePathUdp = 1,
    /// MASQUE over genuine Multipath QUIC.
    MultipathQuic = 2,
    /// Dedicated protected DNS association through one relay, separate from general UDP.
    ProtectedDns = 4,
}

/// One ephemeral local session without destination metadata.
#[derive(Clone, PartialEq, Message)]
pub struct SessionSummary {
    /// Random ephemeral session ID, always 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    /// Transport class.
    #[prost(enumeration = "SessionTransport", tag = "2")]
    pub transport: i32,
    /// Current number of usable paths.
    #[prost(uint32, tag = "3")]
    pub active_paths: u32,
    /// Net user bytes, separate from tunnel bytes.
    #[prost(uint64, tag = "4")]
    pub user_bytes: u64,
    /// Physical outer tunnel bytes.
    #[prost(uint64, tag = "5")]
    pub tunnel_bytes: u64,
}

/// Bounded session response.
#[derive(Clone, PartialEq, Message)]
pub struct SessionList {
    /// Active sessions.
    #[prost(message, repeated, tag = "1")]
    pub sessions: Vec<SessionSummary>,
}

/// Active threshold-verified policy metadata.
#[derive(Clone, PartialEq, Message)]
pub struct PolicySnapshot {
    /// Monotonic manifest version.
    #[prost(uint64, tag = "1")]
    pub manifest_version: u64,
    /// Canonical 32-byte manifest hash.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_hash: Vec<u8>,
    /// Unix millisecond expiration time.
    #[prost(uint64, tag = "3")]
    pub expires_at_ms: u64,
    /// Verified unique production signatures.
    #[prost(uint32, tag = "4")]
    pub verified_signatures: u32,
    /// Whether it is active at the agent's checked clock time.
    #[prost(bool, tag = "5")]
    pub active: bool,
}

/// Independently enabled role state.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct RoleSnapshot {
    /// Client role.
    #[prost(bool, tag = "1")]
    pub client: bool,
    /// Relay role.
    #[prost(bool, tag = "2")]
    pub relay: bool,
    /// Exit role.
    #[prost(bool, tag = "3")]
    pub exit: bool,
}

/// Log severity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, prost::Enumeration)]
#[repr(i32)]
pub enum LogLevel {
    /// Diagnostic detail.
    Debug = 0,
    /// Normal operation.
    Info = 1,
    /// Recoverable degradation.
    Warn = 2,
    /// Operation failed.
    Error = 3,
}

/// Privacy-safe in-memory log record.
#[derive(Clone, PartialEq, Message)]
pub struct LogRecord {
    /// Unix millisecond timestamp.
    #[prost(uint64, tag = "1")]
    pub timestamp_ms: u64,
    /// Severity.
    #[prost(enumeration = "LogLevel", tag = "2")]
    pub level: i32,
    /// Stable bounded event code.
    #[prost(string, tag = "3")]
    pub event_code: String,
    /// Optional 16-byte ephemeral session ID.
    #[prost(bytes = "vec", tag = "4")]
    pub session_id: Vec<u8>,
    /// Optional path number.
    #[prost(uint32, optional, tag = "5")]
    pub path_id: Option<u32>,
}

/// Bounded log response.
#[derive(Clone, PartialEq, Message)]
pub struct LogList {
    /// Recent records.
    #[prost(message, repeated, tag = "1")]
    pub records: Vec<LogRecord>,
}

/// Local protocol failures.
#[derive(Debug, Error)]
pub enum ControlProtocolError {
    /// Socket I/O failed.
    #[error("local control socket I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// Protocol Buffer input was malformed.
    #[error("malformed local control protobuf: {0}")]
    Decode(#[from] prost::DecodeError),
    /// Complete frame exceeds the fixed resource bound.
    #[error("local control frame exceeds {MAX_CONTROL_FRAME} bytes")]
    TooLarge,
    /// A typed invariant failed.
    #[error("invalid local control message: {0}")]
    Invalid(&'static str),
}

/// Validate and encode a request without its length prefix.
///
/// # Errors
///
/// Returns an error when request validation fails or the encoded message exceeds the hard limit.
pub fn encode_request(request: &ControlRequest) -> Result<Vec<u8>, ControlProtocolError> {
    validate_request(request)?;
    encode_message(request)
}

/// Validate and encode a response without its length prefix.
///
/// # Errors
///
/// Returns an error when response validation fails or the encoded message exceeds the hard limit.
pub fn encode_response(response: &ControlResponse) -> Result<Vec<u8>, ControlProtocolError> {
    validate_response(response)?;
    encode_message(response)
}

/// Decode and validate a bounded request payload.
///
/// # Errors
///
/// Returns an error for empty, oversized, malformed, or semantically invalid payloads.
pub fn decode_request(payload: &[u8]) -> Result<ControlRequest, ControlProtocolError> {
    bounded(payload)?;
    let request = ControlRequest::decode(payload)?;
    validate_request(&request)?;
    Ok(request)
}

/// Decode and validate a bounded response payload.
///
/// # Errors
///
/// Returns an error for empty, oversized, malformed, or semantically invalid payloads.
pub fn decode_response(payload: &[u8]) -> Result<ControlResponse, ControlProtocolError> {
    bounded(payload)?;
    let response = ControlResponse::decode(payload)?;
    validate_response(&response)?;
    Ok(response)
}

/// Read one length-prefixed request.
///
/// # Errors
///
/// Returns an error when the stream cannot be read or its frame is empty, oversized, malformed,
/// or semantically invalid.
pub async fn read_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ControlRequest, ControlProtocolError> {
    decode_request(&read_frame(reader).await?)
}

/// Read one length-prefixed response.
///
/// # Errors
///
/// Returns an error when the stream cannot be read or its frame is empty, oversized, malformed,
/// or semantically invalid.
pub async fn read_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ControlResponse, ControlProtocolError> {
    decode_response(&read_frame(reader).await?)
}

/// Validate and write one length-prefixed request.
///
/// # Errors
///
/// Returns an error when request validation, framing, or stream writing fails.
pub async fn write_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: &ControlRequest,
) -> Result<(), ControlProtocolError> {
    write_frame(writer, &encode_request(request)?).await
}

/// Validate and write one length-prefixed response.
///
/// # Errors
///
/// Returns an error when response validation, framing, or stream writing fails.
pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &ControlResponse,
) -> Result<(), ControlProtocolError> {
    write_frame(writer, &encode_response(response)?).await
}

fn encode_message<M: Message>(message: &M) -> Result<Vec<u8>, ControlProtocolError> {
    if message.encoded_len() > MAX_CONTROL_FRAME {
        return Err(ControlProtocolError::TooLarge);
    }
    Ok(message.encode_to_vec())
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, ControlProtocolError> {
    let length = reader.read_u32().await? as usize;
    if length == 0 || length > MAX_CONTROL_FRAME {
        return Err(ControlProtocolError::TooLarge);
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), ControlProtocolError> {
    bounded(payload)?;
    let length = u32::try_from(payload.len()).map_err(|_| ControlProtocolError::TooLarge)?;
    writer.write_u32(length).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

fn bounded(payload: &[u8]) -> Result<(), ControlProtocolError> {
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME {
        Err(ControlProtocolError::TooLarge)
    } else {
        Ok(())
    }
}

fn validate_request(request: &ControlRequest) -> Result<(), ControlProtocolError> {
    validate_header(request.protocol_version, &request.request_id)?;
    match request
        .operation
        .as_ref()
        .ok_or(ControlProtocolError::Invalid("missing operation"))?
    {
        control_request::Operation::Connect(connect) => {
            if let Some(transport) = connect.transport {
                SessionTransport::try_from(transport)
                    .map_err(|_| ControlProtocolError::Invalid("connect transport"))?;
            }
        }
        control_request::Operation::ContentServe(request) => request.validate()?,
        control_request::Operation::ContentPolicyApply(request) => request.validate()?,
        control_request::Operation::ComputeAttach(request) => request.validate()?,
        control_request::Operation::ComputeRemote(request) => request.validate()?,
        control_request::Operation::DpsAssess(request) => request.validate()?,
        control_request::Operation::QuoteAttach(request) => request.validate()?,
        control_request::Operation::QuoteRemote(request) => request.validate()?,
        control_request::Operation::ComputeDiscover(request) => {
            request.eligibility()?;
        }
        control_request::Operation::ContentFetch(request) => request.validate()?,
        control_request::Operation::ContentFetchHttps(request) => request.validate()?,
        control_request::Operation::ContentDownloadHttps(request) => request.validate_download()?,
        control_request::Operation::ContentFetchName(request) => request.validate()?,
        control_request::Operation::ContentLocalFetchName(request) => request.validate()?,
        control_request::Operation::MailboxServe(request) => request.validate()?,
        control_request::Operation::MailboxRemote(request) => request.validate()?,
        control_request::Operation::PrivateStorageServe(request) => request.validate()?,
        control_request::Operation::PrivateStorageGrant(request) => request.validate()?,
        control_request::Operation::PrivateStorageRemote(request) => request.validate()?,
        control_request::Operation::PrivateStorageOutcome(request) => request.validate()?,
        control_request::Operation::StorageFixtureCorrelation(request) => request.validate()?,
        control_request::Operation::PrivateStorageMaintenance(request) => request.validate()?,
        control_request::Operation::BrowserGatewayGrant(request) => request.validate()?,
        control_request::Operation::PrivateStorageAdmission(request) => request.validate()?,
        control_request::Operation::ContentCustody(request) => request.validate()?,
        control_request::Operation::ContentCustodyDiscover(request) => request.validate()?,
        control_request::Operation::ContentImport(request) => request.validate()?,
        control_request::Operation::ContentExport(request) => request.validate()?,
        control_request::Operation::SetRole(change) => {
            NodeRole::try_from(change.role).map_err(|_| ControlProtocolError::Invalid("role"))?;
        }
        control_request::Operation::Logs(query) => {
            if !(1..=1_000).contains(&query.maximum_records) {
                return Err(ControlProtocolError::Invalid("log result bound"));
            }
        }
        control_request::Operation::Status(_)
        | control_request::Operation::Disconnect(_)
        | control_request::Operation::Peers(_)
        | control_request::Operation::Paths(_)
        | control_request::Operation::Sessions(_)
        | control_request::Operation::PolicyStatus(_)
        | control_request::Operation::Roles(_)
        | control_request::Operation::ContentStop(_)
        | control_request::Operation::QuoteDetach(_)
        | control_request::Operation::ContentProviderActivity(_)
        | control_request::Operation::ContentStatus(_) => {}
    }
    Ok(())
}

fn validate_response(response: &ControlResponse) -> Result<(), ControlProtocolError> {
    validate_header(response.protocol_version, &response.request_id)?;
    ControlResult::try_from(response.result)
        .map_err(|_| ControlProtocolError::Invalid("result"))?;
    safe_code(&response.diagnostic_code)?;
    private_storage_detail::validate(response)?;
    let payload = response
        .payload
        .as_ref()
        .ok_or(ControlProtocolError::Invalid("missing response payload"))?;
    match payload {
        control_response::Payload::StorageFixtureCorrelation(snapshot) => {
            validate_fixture_response(response, snapshot)?;
        }
        control_response::Payload::ContentProviderActivity(snapshot) => {
            validate_provider_activity_response(response, snapshot)?;
        }
        control_response::Payload::Peers(list) => validate_peer_list(list)?,
        control_response::Payload::Paths(list) => {
            list_len(list.paths.len())?;
            for path in &list.paths {
                fixed_or_empty(&path.route_context_id, 16, false)?;
                if !(1..=8).contains(&path.path_id) {
                    return Err(ControlProtocolError::Invalid("path ID"));
                }
                peer_id(&path.relay_peer_id)?;
                peer_id(&path.exit_peer_id)?;
                PathState::try_from(path.state)
                    .map_err(|_| ControlProtocolError::Invalid("path state"))?;
            }
        }
        control_response::Payload::Sessions(list) => {
            list_len(list.sessions.len())?;
            for session in &list.sessions {
                fixed_or_empty(&session.session_id, 16, false)?;
                SessionTransport::try_from(session.transport)
                    .map_err(|_| ControlProtocolError::Invalid("session transport"))?;
                if session.active_paths > 8 {
                    return Err(ControlProtocolError::Invalid("session path count"));
                }
            }
        }
        control_response::Payload::Policy(policy) => {
            fixed_or_empty(&policy.policy_hash, 32, !policy.active)?;
            if policy.active
                && (policy.manifest_version == 0
                    || policy.expires_at_ms == 0
                    || policy.verified_signatures == 0)
            {
                return Err(ControlProtocolError::Invalid("active policy metadata"));
            }
        }
        control_response::Payload::Logs(list) => {
            if list.records.len() > 1_000 {
                return Err(ControlProtocolError::Invalid("log result bound"));
            }
            for record in &list.records {
                LogLevel::try_from(record.level)
                    .map_err(|_| ControlProtocolError::Invalid("log level"))?;
                safe_code(&record.event_code)?;
                fixed_or_empty(&record.session_id, 16, true)?;
                if record.path_id.is_some_and(|path| !(1..=8).contains(&path)) {
                    return Err(ControlProtocolError::Invalid("log path ID"));
                }
            }
        }
        control_response::Payload::Content(receipt) => validate_content_receipt(receipt)?,
        control_response::Payload::ContentPolicy(receipt) => receipt.validate()?,
        control_response::Payload::ContentTransferReady(ready) => ready.validate()?,
        control_response::Payload::HttpsContentTransferReady(ready) => ready.validate()?,
        control_response::Payload::NamedContentTransferReady(ready) => ready.validate()?,
        control_response::Payload::MailboxReady(ready) => ready.validate()?,
        control_response::Payload::PrivateStorageReady(ready) => ready.validate()?,
        control_response::Payload::PrivateStorageOutcome(outcome) => {
            validate_storage_outcome_response(response, outcome)?;
        }
        control_response::Payload::PrivateStorageMaintenanceReady(ready) => ready.validate()?,
        control_response::Payload::PrivateStorageGrant(grant) => grant.validate()?,
        control_response::Payload::BrowserGatewayGranted(grant) => grant.validate()?,
        control_response::Payload::PrivateStorageAdmission(status) => status.validate()?,
        control_response::Payload::ContentCustodyReady(ready) => ready.validate()?,
        control_response::Payload::ContentCustodyDiscovered(discovered) => discovered.validate()?,
        control_response::Payload::ComputeReady(ready) => ready.validate()?,
        control_response::Payload::DpsAssessment(assessment) => assessment.validate()?,
        control_response::Payload::QuoteReady(ready) => ready.validate()?,
        control_response::Payload::ComputeDiscovered(discovered) => discovered.validate()?,
        control_response::Payload::ComputeTranscript(transcript) => transcript.validate()?,
        control_response::Payload::Ack(_)
        | control_response::Payload::Status(_)
        | control_response::Payload::Roles(_) => {}
    }
    Ok(())
}

fn validate_peer_list(list: &PeerList) -> Result<(), ControlProtocolError> {
    list_len(list.peers.len())?;
    for peer in &list.peers {
        peer_id(&peer.peer_id)?;
        Reachability::try_from(peer.reachability)
            .map_err(|_| ControlProtocolError::Invalid("reachability"))?;
        if peer.role_bits & !0b111 != 0 {
            return Err(ControlProtocolError::Invalid("peer role bits"));
        }
    }
    Ok(())
}

fn validate_fixture_response(
    response: &ControlResponse,
    snapshot: &StorageFixtureCorrelationResponse,
) -> Result<(), ControlProtocolError> {
    snapshot.validate()?;
    if response.result != ControlResult::Ok as i32
        || response.diagnostic_code != "STORAGE_FIXTURE_CORRELATION"
    {
        return Err(ControlProtocolError::Invalid(
            "storage fixture correlation envelope",
        ));
    }
    Ok(())
}

fn validate_provider_activity_response(
    response: &ControlResponse,
    snapshot: &ContentProviderActivity,
) -> Result<(), ControlProtocolError> {
    snapshot.validate()?;
    if response.result != ControlResult::Ok as i32
        || response.diagnostic_code != "CONTENT_PROVIDER_ACTIVITY"
    {
        return Err(ControlProtocolError::Invalid(
            "content provider activity envelope",
        ));
    }
    Ok(())
}

fn validate_storage_outcome_response(
    response: &ControlResponse,
    outcome: &PrivateStorageOutcome,
) -> Result<(), ControlProtocolError> {
    outcome.validate()?;
    if response.result != ControlResult::Ok as i32
        || response.diagnostic_code != "PRIVATE_STORAGE_OUTCOME"
    {
        return Err(ControlProtocolError::Invalid(
            "private storage outcome envelope",
        ));
    }
    Ok(())
}

fn validate_content_receipt(receipt: &ContentReceipt) -> Result<(), ControlProtocolError> {
    if receipt.bytes > 256 * 1024 * 1024
        // Disjoint 206 ranges may precede one valid full 200 response: at most two
        // object budgets, without falsely dropping the already transferred bytes.
        || receipt.origin_body_bytes > 512 * 1024 * 1024
        || receipt.origin_authority_body_bytes > 64 * 1024
        || receipt.peer_bytes > 256 * 1024 * 1024
        || receipt.origin_range_requests > 1024
        || (!receipt.origin_authenticated
            && (receipt.origin_body_bytes != 0 || receipt.origin_range_requests != 0
                || receipt.origin_authority_body_bytes != 0))
        || receipt.chunks > 1024
        || receipt.providers_used > 16
        || receipt.publications > 64
        || receipt.replica_chunks > 65_536
        || receipt.replica_bytes > 256 * 1024 * 1024
        || receipt.replica_publications > 64
        || receipt.provider_peer_ids.len() != receipt.providers_used as usize
    {
        return Err(ControlProtocolError::Invalid("invalid content receipt"));
    }
    let mut unique = std::collections::HashSet::new();
    if !receipt.control_relay_peer_id.is_empty() {
        peer_id(&receipt.control_relay_peer_id)?;
    }
    for provider in &receipt.provider_peer_ids {
        peer_id(provider)?;
        if !unique.insert(provider) || *provider == receipt.control_relay_peer_id {
            return Err(ControlProtocolError::Invalid("duplicate content provider"));
        }
    }
    Ok(())
}

fn validate_header(version: u32, request_id: &[u8]) -> Result<(), ControlProtocolError> {
    if version != CONTROL_PROTOCOL_VERSION {
        return Err(ControlProtocolError::Invalid("protocol version"));
    }
    fixed_or_empty(request_id, 16, false)
}

fn fixed_or_empty(
    value: &[u8],
    exact: usize,
    empty_allowed: bool,
) -> Result<(), ControlProtocolError> {
    if value.len() == exact || (empty_allowed && value.is_empty()) {
        Ok(())
    } else {
        Err(ControlProtocolError::Invalid("fixed-width field"))
    }
}

fn peer_id(value: &str) -> Result<(), ControlProtocolError> {
    if value.is_empty()
        || value.len() > MAX_PEER_ID_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(ControlProtocolError::Invalid("peer ID"));
    }
    Ok(())
}

fn safe_code(value: &str) -> Result<(), ControlProtocolError> {
    if value.is_empty()
        || value.len() > MAX_CODE_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(ControlProtocolError::Invalid("diagnostic code"));
    }
    Ok(())
}

fn list_len(length: usize) -> Result<(), ControlProtocolError> {
    if length > MAX_LIST_ITEMS {
        Err(ControlProtocolError::Invalid("list bound"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_request() -> ControlRequest {
        ControlRequest {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            request_id: vec![7; 16],
            operation: Some(control_request::Operation::Status(Empty {})),
        }
    }

    #[test]
    fn request_round_trip_is_bounded_and_typed() {
        let encoded = encode_request(&status_request()).expect("valid request");
        assert_eq!(decode_request(&encoded).expect("decode"), status_request());

        let connect = ControlRequest {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            request_id: vec![8; 16],
            operation: Some(control_request::Operation::Connect(ConnectRequest {
                transport: Some(SessionTransport::MultipathQuic as i32),
            })),
        };
        let encoded = encode_request(&connect).expect("typed connect request");
        assert_eq!(decode_request(&encoded).expect("decode connect"), connect);
    }

    #[test]
    fn protected_dns_connect_is_additive_and_typed() {
        assert_eq!(SessionTransport::ProtectedDns as i32, 4);
        for transport in [None, Some(0), Some(1), Some(2), Some(4)] {
            let mut request = status_request();
            request.operation = Some(control_request::Operation::Connect(ConnectRequest {
                transport,
            }));
            let wire = encode_request(&request).expect("supported connect purpose");
            assert_eq!(decode_request(&wire).expect("bounded request"), request);
        }
        let mut request = status_request();
        request.operation = Some(control_request::Operation::Connect(ConnectRequest {
            transport: Some(3),
        }));
        assert!(encode_request(&request).is_err());
    }

    #[test]
    fn rejects_unknown_versions_roles_and_transports() {
        let mut request = status_request();
        request.protocol_version = CONTROL_PROTOCOL_VERSION + 1;
        assert!(encode_request(&request).is_err());

        request.protocol_version = CONTROL_PROTOCOL_VERSION;
        request.operation = Some(control_request::Operation::SetRole(RoleChange {
            role: 99,
            enabled: false,
        }));
        assert!(encode_request(&request).is_err());

        request.operation = Some(control_request::Operation::Connect(ConnectRequest {
            transport: Some(99),
        }));
        assert!(encode_request(&request).is_err());
    }

    #[test]
    fn every_explicit_role_toggle_round_trips_for_agent_side_validation() {
        for role in [NodeRole::Client, NodeRole::Relay, NodeRole::Exit] {
            for enabled in [false, true] {
                let mut request = status_request();
                request.operation = Some(control_request::Operation::SetRole(RoleChange {
                    role: role as i32,
                    enabled,
                }));
                let bytes = encode_request(&request).expect("valid role toggle");
                assert_eq!(decode_request(&bytes).expect("role toggle"), request);
            }
        }
    }

    #[test]
    fn response_rejects_destination_like_free_text() {
        let response = ControlResponse {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            request_id: vec![1; 16],
            result: ControlResult::Policy as i32,
            diagnostic_code: "example.com".to_owned(),
            private_storage_remote_detail: None,
            payload: Some(control_response::Payload::Ack(Empty {})),
        };
        assert!(encode_response(&response).is_err());
    }

    #[tokio::test]
    async fn frame_reader_rejects_length_before_allocation() {
        let oversized = u32::try_from(MAX_CONTROL_FRAME + 1)
            .expect("bound fits")
            .to_be_bytes();
        let mut input = oversized.as_slice();
        assert!(matches!(
            read_request(&mut input).await,
            Err(ControlProtocolError::TooLarge)
        ));
    }
}
