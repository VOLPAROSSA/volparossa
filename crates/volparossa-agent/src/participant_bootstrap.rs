use std::{future::Future, net::IpAddr, path::Path};

use libp2p::{Multiaddr, multiaddr::Protocol, swarm::SwarmEvent};
use thiserror::Error;
use volparossa_config::{
    Config, MAX_BOOTSTRAP_PEERS, MAX_NETWORK_ADDRESS_BYTES, NetworkConfig, NetworkUplink,
    RolesConfig, RuntimeMode,
};
use volparossa_core::is_public_routable_ip;
use volparossa_discovery::{DiscoveryEvent, DiscoveryProtocolRoles, DiscoveryService};
use volparossa_identity::{Identity, IdentityStore};

use crate::{
    AgentError,
    discovery::{DiscoveryRuntimeError, configure_network},
    roles::ensure_private_state_directory,
    secret::read_identity_credential,
};

pub(crate) const CONTACTS: &str = include_str!("../../../config/participant-bootstrap-peers.txt");

const PARTICIPANT_PORT: u16 = 41745;

/// Run the discovery listener with a prepared desktop identity and no routing roles.
///
/// # Errors
/// Rejects unsafe identity state, invalid release contacts and discovery initialization failure.
pub async fn serve_participant<F>(identity_directory: &Path, shutdown: F) -> Result<(), AgentError>
where
    F: Future<Output = ()>,
{
    if nix::unistd::geteuid().is_root()
        || !identity_directory.is_absolute()
        || identity_directory.canonicalize()? != identity_directory
    {
        return Err(AgentError::UnsafeConfig);
    }
    ensure_private_state_directory(identity_directory)?;
    let passphrase = read_identity_credential(&identity_directory.join("passphrase"))?;
    let identity = IdentityStore::new(identity_directory.join("identity.key")).load(&passphrase)?;
    drop(passphrase);
    let mut config = Config::default();
    config.network.listen_addresses = vec![
        format!("/ip4/0.0.0.0/tcp/{PARTICIPANT_PORT}"),
        format!("/ip4/0.0.0.0/udp/{PARTICIPANT_PORT}/quic-v1"),
        format!("/ip6/::/tcp/{PARTICIPANT_PORT}"),
        format!("/ip6/::/udp/{PARTICIPANT_PORT}/quic-v1"),
    ];
    config.network.bootstrap_peers = parse(CONTACTS).map_err(|_| AgentError::BootstrapContacts)?;
    let mut service = participant_discovery(&identity, &config)?;
    tokio::pin!(shutdown);
    let mut listening = false;
    loop {
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            event = service.next_event() => {
                if !listening && matches!(event, DiscoveryEvent::Other(SwarmEvent::NewListenAddr { .. })) {
                    tracing::info!(diagnostic_code = "PARTICIPANT_LISTENING", "participant discovery is listening");
                    listening = true;
                }
            }
        }
    }
}

fn participant_discovery(
    identity: &Identity,
    config: &Config,
) -> Result<DiscoveryService, DiscoveryRuntimeError> {
    let mut service = DiscoveryService::new_with_protocol_roles(
        identity.keypair().clone(),
        DiscoveryProtocolRoles::new(false, false, false),
    )
    .map_err(|_| DiscoveryRuntimeError::Build)?;
    configure_network(&mut service, config)?;
    Ok(service)
}

#[derive(Debug, Error)]
#[error("invalid release bootstrap contact list")]
pub(crate) struct InvalidContacts;

pub(crate) fn apply(
    config: &mut Config,
    roles: RolesConfig,
    release_contacts: &str,
) -> Result<(), InvalidContacts> {
    if roles == RolesConfig::default()
        || config.runtime_mode != RuntimeMode::Production
        || config.network.uplink != NetworkUplink::IndependentInternet
        || config.network.name != NetworkConfig::default().name
        || config.wifi_mesh.enabled
        || !config.network.bootstrap_peers.is_empty()
    {
        return Ok(());
    }

    config.network.bootstrap_peers = parse(release_contacts)?;
    Ok(())
}

fn parse(contents: &str) -> Result<Vec<String>, InvalidContacts> {
    if contents.len() > MAX_BOOTSTRAP_PEERS * MAX_NETWORK_ADDRESS_BYTES {
        return Err(InvalidContacts);
    }
    let mut peers = Vec::new();
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let address: Multiaddr = line.parse().map_err(|_| InvalidContacts)?;
        let mut protocols = address.iter();
        let ip = match protocols.next() {
            Some(Protocol::Ip4(ip)) => IpAddr::V4(ip),
            Some(Protocol::Ip6(ip)) => IpAddr::V6(ip),
            _ => return Err(InvalidContacts),
        };
        let transport = match protocols.next() {
            Some(Protocol::Tcp(port)) if port != 0 => true,
            Some(Protocol::Udp(port)) if port != 0 => {
                matches!(protocols.next(), Some(Protocol::QuicV1))
            }
            _ => false,
        };
        if !is_public_routable_ip(ip)
            || !transport
            || !matches!(protocols.next(), Some(Protocol::P2p(_)))
            || protocols.next().is_some()
            || peers.len() == MAX_BOOTSTRAP_PEERS
        {
            return Err(InvalidContacts);
        }
        let canonical = address.to_string();
        if peers.contains(&canonical) {
            return Err(InvalidContacts);
        }
        peers.push(canonical);
    }
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use libp2p::identity::Keypair;

    use super::*;

    #[test]
    fn release_contacts_seed_participation_without_replacing_operator_contacts() {
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let packaged = format!("/ip4/1.1.1.1/udp/4001/quic-v1/p2p/{peer}");
        let manual = format!("/ip4/10.1.0.2/tcp/4020/p2p/{peer}");
        let roles = RolesConfig {
            relay: true,
            ..RolesConfig::default()
        };

        let mut active = Config::default();
        apply(&mut active, roles, &packaged).expect("release contacts are valid");

        let mut configured = Config::default();
        configured.network.bootstrap_peers = vec![manual.clone()];
        apply(&mut configured, roles, &packaged).expect("operator contacts remain valid");

        let mut dormant = Config::default();
        apply(&mut dormant, RolesConfig::default(), &packaged).expect("installation stays dormant");

        assert_eq!(active.network.bootstrap_peers, vec![packaged]);
        assert_eq!(configured.network.bootstrap_peers, vec![manual]);
        assert!(dormant.network.bootstrap_peers.is_empty());
    }

    #[test]
    fn distribution_contacts_require_a_numeric_public_endpoint_and_peer_identity() {
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        for invalid in [
            format!("/ip4/192.168.1.9/tcp/4001/p2p/{peer}"),
            format!("/dns4/core.example.org/tcp/4001/p2p/{peer}"),
            format!("/ip4/1.1.1.1/tcp/0/p2p/{peer}"),
            String::from("/ip4/1.1.1.1/udp/4001/quic-v1"),
        ] {
            assert!(parse(&invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn source_bound_release_contacts_are_valid() {
        parse(CONTACTS).expect("the compiled release contacts must pass the runtime parser");
    }

    #[tokio::test]
    async fn participant_with_no_other_contacts_listens_and_accepts_a_later_peer() {
        let identity = Identity::generate();
        let mut config = Config::default();
        config.network.listen_addresses = vec!["/ip4/127.0.0.1/tcp/0".to_owned()];
        config.network.bootstrap_peers = vec![format!(
            "/ip4/127.0.0.1/tcp/41745/p2p/{}",
            identity.peer_id()
        )];
        let mut first = participant_discovery(&identity, &config).expect("first participant");
        let mut later =
            DiscoveryService::new(Keypair::generate_ed25519()).expect("later participant");
        let later_id = *later.local_peer_id();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let address = loop {
                if let DiscoveryEvent::Other(SwarmEvent::NewListenAddr { address, .. }) =
                    first.next_event().await
                {
                    break address;
                }
            };
            let contact = volparossa_discovery::PeerLink::new(*first.local_peer_id(), address)
                .expect("reachable first participant");
            later.dial_peerlink(&contact).expect("later peer dials");
            loop {
                tokio::select! {
                    event = first.next_event() => {
                        if let DiscoveryEvent::Other(SwarmEvent::ConnectionEstablished { peer_id, .. }) = event {
                            assert_eq!(peer_id, later_id);
                            break;
                        }
                    }
                    _ = later.next_event() => {}
                }
            }
        })
        .await
        .expect("authenticated inbound connection");
    }
}
