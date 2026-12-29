//! DNS-SD room discovery for private IPv4 endpoints.
//!
//! Advertise and resolve `_mauri-room._tcp.local.` records that bind a
//! canonical room UUID to a content-release hash. Records carry endpoints
//! only: no admission ticket and no TLS pin.

use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

/// Scoped DNS-SD service type and domain.
pub const SERVICE_TYPE: &str = "_mauri-room._tcp.local.";

/// Maximum private IPv4 endpoints accepted or returned.
pub const MAX_ADDRESSES: usize = 8;

/// Maximum browse events consumed by one resolve.
pub const MAX_BROWSE_EVENTS: usize = 32;

const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";
const RELEASE_HEX_LEN: usize = 64;
const MAX_INSTANCE_LEN: usize = 63;
const TXT_ROOM: &str = "room";
const TXT_RELEASE: &str = "release";
const FORBIDDEN_TXT: &[&str] = &["ticket", "pin", "grant", "fingerprint"];

/// Discovery failure. Messages never include ticket or pin material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRoom,
    InvalidRelease,
    InvalidAddress,
    TooManyAddresses,
    EmptyAddresses,
    Backend,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRoom => "invalid room id",
            Self::InvalidRelease => "invalid release hash",
            Self::InvalidAddress => "invalid private ipv4 endpoint",
            Self::TooManyAddresses => "too many discovery addresses",
            Self::EmptyAddresses => "missing discovery addresses",
            Self::Backend => "dns-sd backend error",
        })
    }
}

impl std::error::Error for Error {}

/// Live DNS-SD publication. Dropping it unregisters every advertised instance.
#[must_use = "dropping Publication immediately withdraws the DNS-SD advertisement"]
pub struct Publication {
    daemon: ServiceDaemon,
    fullnames: Vec<String>,
}

impl Drop for Publication {
    fn drop(&mut self) {
        for fullname in &self.fullnames {
            let _ = self.daemon.unregister(fullname);
        }
        let _ = self.daemon.shutdown();
    }
}

struct BrowseSession {
    daemon: ServiceDaemon,
    active: bool,
}

impl BrowseSession {
    fn start() -> Result<(Self, mdns_sd::Receiver<ServiceEvent>), Error> {
        let daemon = ipv4_daemon()?;
        let receiver = daemon.browse(SERVICE_TYPE).map_err(|_| Error::Backend)?;
        Ok((
            Self {
                daemon,
                active: true,
            },
            receiver,
        ))
    }

    fn unsubscribe(&mut self) {
        if self.active {
            let _ = self.daemon.stop_browse(SERVICE_TYPE);
            let _ = self.daemon.shutdown();
            self.active = false;
        }
    }
}

impl Drop for BrowseSession {
    fn drop(&mut self) {
        self.unsubscribe();
    }
}

/// Publish `addresses` for `room` and `release` until the returned handle drops.
pub fn advertise(
    room: &str,
    release: &str,
    addresses: &[SocketAddrV4],
) -> Result<Publication, Error> {
    validate_room(room)?;
    validate_release(release)?;
    let endpoints = normalize_endpoints(addresses)?;

    let daemon = ipv4_daemon()?;
    let mut fullnames = Vec::new();
    for group in group_by_port(&endpoints) {
        let info = service_info(room, release, &group)?;
        let fullname = info.get_fullname().to_string();
        daemon.register(info).map_err(|_| Error::Backend)?;
        fullnames.push(fullname);
    }

    Ok(Publication { daemon, fullnames })
}

/// One-shot browse for private IPv4 endpoints matching `room` and `release`.
pub fn resolve(room: &str, release: &str, timeout: Duration) -> Result<Vec<SocketAddrV4>, Error> {
    validate_room(room)?;
    validate_release(release)?;
    if timeout.is_zero() {
        return Ok(Vec::new());
    }

    let (mut session, receiver) = BrowseSession::start()?;
    let deadline = Instant::now() + timeout;
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut events = 0usize;

    while events < MAX_BROWSE_EVENTS && found.len() < MAX_ADDRESSES {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match receiver.recv_timeout(deadline.saturating_duration_since(now)) {
            Ok(event) => {
                events += 1;
                if let ServiceEvent::ServiceResolved(info) = event {
                    absorb_resolved(&info, room, release, &mut found, &mut seen);
                }
            }
            Err(_) => break,
        }
    }

    session.unsubscribe();
    Ok(found)
}

fn ipv4_daemon() -> Result<ServiceDaemon, Error> {
    let daemon = ServiceDaemon::new().map_err(|_| Error::Backend)?;
    // Bind IPv4 on every eligible NIC, including Ethernet, Wi-Fi and VPN.
    // Do not pin the daemon to a single interface name.
    let _ = daemon.disable_interface(IfKind::IPv6);
    daemon
        .enable_interface(IfKind::IPv4)
        .map_err(|_| Error::Backend)?;
    Ok(daemon)
}

fn service_info(
    room: &str,
    release: &str,
    group: &[(Ipv4Addr, u16)],
) -> Result<ServiceInfo, Error> {
    let port = group[0].1;
    let instance = instance_name(room, group[0].0, port);
    if instance.len() > MAX_INSTANCE_LEN {
        return Err(Error::Backend);
    }
    let host = format!("{room}.local.");
    let ips = group
        .iter()
        .map(|(ip, _)| ip.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let properties = [(TXT_ROOM, room), (TXT_RELEASE, release)];
    ServiceInfo::new(
        SERVICE_TYPE,
        &instance,
        &host,
        ips.as_str(),
        port,
        &properties[..],
    )
    .map_err(|_| Error::Backend)
}

fn instance_name(room: &str, ip: Ipv4Addr, port: u16) -> String {
    let octets = ip.octets();
    format!(
        "{room}-{}-{}-{}-{}-{port}",
        octets[0], octets[1], octets[2], octets[3]
    )
}

fn absorb_resolved(
    info: &ServiceInfo,
    room: &str,
    release: &str,
    found: &mut Vec<SocketAddrV4>,
    seen: &mut HashSet<SocketAddrV4>,
) {
    if forbidden_txt(info) {
        return;
    }
    if info.get_property_val_str(TXT_ROOM) != Some(room) {
        return;
    }
    if info.get_property_val_str(TXT_RELEASE) != Some(release) {
        return;
    }
    let port = info.get_port();
    if port == 0 {
        return;
    }
    for addr in info.get_addresses_v4() {
        if found.len() >= MAX_ADDRESSES {
            return;
        }
        let endpoint = SocketAddrV4::new(*addr, port);
        if !is_private_endpoint(&endpoint) {
            continue;
        }
        if seen.insert(endpoint) {
            found.push(endpoint);
        }
    }
}

fn forbidden_txt(info: &ServiceInfo) -> bool {
    FORBIDDEN_TXT
        .iter()
        .any(|key| info.get_property_val_str(key).is_some())
}

fn normalize_endpoints(addresses: &[SocketAddrV4]) -> Result<Vec<SocketAddrV4>, Error> {
    if addresses.is_empty() {
        return Err(Error::EmptyAddresses);
    }
    if addresses.len() > MAX_ADDRESSES {
        return Err(Error::TooManyAddresses);
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for endpoint in addresses {
        if !is_private_endpoint(endpoint) {
            return Err(Error::InvalidAddress);
        }
        if seen.insert(*endpoint) {
            out.push(*endpoint);
        }
    }
    if out.is_empty() {
        return Err(Error::EmptyAddresses);
    }
    Ok(out)
}

fn group_by_port(endpoints: &[SocketAddrV4]) -> Vec<Vec<(Ipv4Addr, u16)>> {
    let mut groups: Vec<Vec<(Ipv4Addr, u16)>> = Vec::new();
    for endpoint in endpoints {
        let item = (*endpoint.ip(), endpoint.port());
        if let Some(group) = groups.iter_mut().find(|g| g[0].1 == item.1) {
            group.push(item);
        } else {
            groups.push(vec![item]);
        }
    }
    groups
}

fn is_private_endpoint(endpoint: &SocketAddrV4) -> bool {
    endpoint.port() != 0 && endpoint.ip().is_private()
}

fn validate_room(room: &str) -> Result<(), Error> {
    if room == NIL_UUID {
        return Err(Error::InvalidRoom);
    }
    let bytes = room.as_bytes();
    if bytes.len() != 36 {
        return Err(Error::InvalidRoom);
    }
    for (i, b) in bytes.iter().copied().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return Err(Error::InvalidRoom);
                }
            }
            14 => {
                if b != b'4' {
                    return Err(Error::InvalidRoom);
                }
            }
            19 => {
                if !matches!(b, b'8' | b'9' | b'a' | b'b') {
                    return Err(Error::InvalidRoom);
                }
            }
            _ => {
                if !is_lower_hex(b) {
                    return Err(Error::InvalidRoom);
                }
            }
        }
    }
    Ok(())
}

fn validate_release(release: &str) -> Result<(), Error> {
    if release.len() == RELEASE_HEX_LEN && release.bytes().all(is_lower_hex) {
        Ok(())
    } else {
        Err(Error::InvalidRelease)
    }
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};

    const ROOM: &str = "550e8400-e29b-41d4-a716-446655440000";
    const RELEASE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const LAN_ADDR_ENV: &str = "DISCOVERY_LAN_ADDR";

    fn lan(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)
    }

    #[test]
    fn room_must_be_canonical_uuid_v4() {
        assert!(validate_room(ROOM).is_ok());
        assert_eq!(validate_room("not-a-uuid"), Err(Error::InvalidRoom));
        assert_eq!(
            validate_room("550E8400-E29B-41D4-A716-446655440000"),
            Err(Error::InvalidRoom)
        );
        assert_eq!(validate_room(NIL_UUID), Err(Error::InvalidRoom));
        assert_eq!(
            validate_room("550e8400-e29b-11d4-a716-446655440000"),
            Err(Error::InvalidRoom)
        );
    }

    #[test]
    fn release_must_be_sha256_hex() {
        assert!(validate_release(RELEASE).is_ok());
        assert_eq!(validate_release("abc"), Err(Error::InvalidRelease));
        assert_eq!(
            validate_release("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),
            Err(Error::InvalidRelease)
        );
        assert_eq!(
            validate_release("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde"),
            Err(Error::InvalidRelease)
        );
    }

    #[test]
    fn endpoints_must_be_private_ipv4() {
        assert!(is_private_endpoint(&lan(10, 0, 0, 8, 4433)));
        assert!(is_private_endpoint(&lan(172, 16, 1, 2, 4433)));
        assert!(is_private_endpoint(&lan(192, 168, 1, 20, 4433)));
        assert!(!is_private_endpoint(&lan(8, 8, 8, 8, 4433)));
        assert!(!is_private_endpoint(&lan(127, 0, 0, 1, 4433)));
        assert!(!is_private_endpoint(&lan(192, 168, 1, 20, 0)));
        assert!(!is_private_endpoint(&SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            4433
        )));
    }

    #[test]
    fn advertise_and_resolve_reject_invalid_identity() {
        let addr = lan(192, 168, 0, 10, 9000);
        assert!(matches!(
            advertise("bad", RELEASE, &[addr]),
            Err(Error::InvalidRoom)
        ));
        assert!(matches!(
            advertise(ROOM, "zz", &[addr]),
            Err(Error::InvalidRelease)
        ));
        assert_eq!(
            resolve("bad", RELEASE, Duration::from_millis(1)).unwrap_err(),
            Error::InvalidRoom
        );
        assert_eq!(
            resolve(ROOM, "zz", Duration::from_millis(1)).unwrap_err(),
            Error::InvalidRelease
        );
    }

    #[test]
    fn advertise_rejects_public_empty_and_overflow() {
        assert!(matches!(
            advertise(ROOM, RELEASE, &[]),
            Err(Error::EmptyAddresses)
        ));
        assert!(matches!(
            advertise(ROOM, RELEASE, &[lan(1, 1, 1, 1, 9)]),
            Err(Error::InvalidAddress)
        ));
        let too_many: Vec<_> = (1..=9).map(|i| lan(10, 0, 0, i, 9000)).collect();
        assert!(matches!(
            advertise(ROOM, RELEASE, &too_many),
            Err(Error::TooManyAddresses)
        ));
    }

    #[test]
    fn txt_records_omit_ticket_and_pin() {
        let props = [(TXT_ROOM, ROOM), (TXT_RELEASE, RELEASE)];
        let keys: Vec<_> = props.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, vec![TXT_ROOM, TXT_RELEASE]);
        for forbidden in FORBIDDEN_TXT {
            assert!(!keys.contains(forbidden));
        }
        assert!(props.iter().all(|(_, v)| *v != "ticket" && *v != "pin"));
    }

    #[test]
    fn service_type_is_scoped_mauri_room() {
        assert_eq!(SERVICE_TYPE, "_mauri-room._tcp.local.");
        assert_eq!(MAX_ADDRESSES, 8);
        let name = instance_name(ROOM, Ipv4Addr::new(192, 168, 1, 4), 7777);
        assert!(name.len() <= MAX_INSTANCE_LEN);
        assert!(!name.contains("ticket"));
        assert!(!name.contains("pin"));
        let longest = instance_name(ROOM, Ipv4Addr::new(255, 255, 255, 255), u16::MAX);
        assert!(longest.len() <= MAX_INSTANCE_LEN);
        let info = service_info(
            ROOM,
            RELEASE,
            &[(Ipv4Addr::new(255, 255, 255, 255), u16::MAX)],
        )
        .unwrap();
        let instance = info.get_fullname().split('.').next().unwrap();
        assert!(instance.len() <= MAX_INSTANCE_LEN);
        assert_eq!(instance, longest);
    }

    #[test]
    fn absorb_resolved_reads_service_info_ipv4() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let info = service_info(ROOM, RELEASE, &[(ip, 4433)]).unwrap();
        assert!(info.get_addresses_v4().contains(&ip));
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        absorb_resolved(&info, ROOM, RELEASE, &mut found, &mut seen);
        assert_eq!(found, vec![lan(192, 168, 1, 20, 4433)]);
    }

    #[test]
    fn normalize_uniques_and_keeps_private_only() {
        let a = lan(10, 1, 2, 3, 4000);
        let out = normalize_endpoints(&[a, a]).unwrap();
        assert_eq!(out, vec![a]);
        let grouped = group_by_port(&[a, lan(10, 1, 2, 4, 4000), lan(10, 1, 2, 5, 4001)]);
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[0].len(), 2);
    }

    #[test]
    fn resolve_zero_timeout_is_empty_without_browse() {
        let found = resolve(ROOM, RELEASE, Duration::ZERO).unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn socket_addr_v4_shape_stays_ipv4() {
        let addr = SocketAddr::V4(lan(192, 168, 10, 2, 1234));
        match addr.ip() {
            IpAddr::V4(ip) => assert!(ip.is_private()),
            IpAddr::V6(_) => panic!("discovery endpoints are ipv4"),
        }
    }

    fn lan_endpoint_from_env() -> Option<SocketAddrV4> {
        let raw = std::env::var(LAN_ADDR_ENV).ok()?;
        if raw.is_empty() {
            return None;
        }
        let endpoint = if let Ok(addr) = raw.parse::<SocketAddrV4>() {
            addr
        } else {
            let ip: Ipv4Addr = raw
                .parse()
                .unwrap_or_else(|_| panic!("{LAN_ADDR_ENV} must be a private IPv4 host or host:port"));
            SocketAddrV4::new(ip, 17443)
        };
        assert!(
            is_private_endpoint(&endpoint),
            "{LAN_ADDR_ENV} must be a private IPv4 endpoint"
        );
        Some(endpoint)
    }

    #[test]
    fn real_advertise_and_resolve_when_lan_env_set() {
        let Some(endpoint) = lan_endpoint_from_env() else {
            return;
        };
        let publication = advertise(ROOM, RELEASE, &[endpoint]).expect("advertise LAN endpoint");
        let found = resolve(ROOM, RELEASE, Duration::from_secs(8)).expect("resolve LAN endpoint");
        drop(publication);
        assert!(
            found.contains(&endpoint),
            "resolved endpoints must include the advertised private LAN address"
        );
    }
}
