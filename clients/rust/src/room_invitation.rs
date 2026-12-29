//! Feature-independent neutral room invitation fields.
//!
//! [`RoomInvitation`] carries a validated seat count, canonical room and ticket
//! identifiers, a content-release digest, and optional LAN endpoints with a TLS
//! SHA-256 leaf DER fingerprint. Application URL schemes, UI adapters, and
//! product deep links stay outside this module. [`fmt::Debug`] redacts admission
//! tickets and never prints them.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Minimum seats in a shared invitation.
pub const MIN_SEATS: u8 = 2;
/// Maximum seats in a shared invitation.
pub const MAX_SEATS: u8 = 8;
/// Canonical content-release digest length in lowercase hex digits.
pub const CONTENT_RELEASE_HEX_LEN: usize = 64;
/// Canonical TLS SHA-256 leaf DER fingerprint length in lowercase hex digits.
pub const TLS_FINGERPRINT_HEX_LEN: usize = 64;
/// Bound on optional LAN endpoints carried by one invitation.
pub const MAX_LAN_ENDPOINTS: usize = 8;
/// Bound on one LAN endpoint URL.
pub const MAX_LAN_ENDPOINT_CHARS: usize = 256;

const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";
const REDACTED_TICKET: &str = "<redacted>";

/// Invitation validation failure. Messages never include ticket material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvitationError {
    InvalidCount,
    InvalidRoom,
    InvalidTicket,
    InvalidRelease,
    InvalidLanEndpoint,
    InvalidFingerprint,
    MissingFingerprint,
    TooManyLanEndpoints,
}

impl fmt::Display for InvitationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCount => "invalid seat count",
            Self::InvalidRoom => "invalid room id",
            Self::InvalidTicket => "invalid ticket",
            Self::InvalidRelease => "invalid content release",
            Self::InvalidLanEndpoint => "invalid lan endpoint",
            Self::InvalidFingerprint => "invalid tls fingerprint",
            Self::MissingFingerprint => "missing tls fingerprint",
            Self::TooManyLanEndpoints => "too many lan endpoints",
        })
    }
}

impl std::error::Error for InvitationError {}

/// Neutral validated invitation. Ticket is admission secret material.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomInvitation {
    /// Seat count in `2..=8`.
    pub count: u8,
    /// Canonical lowercase non-nil UUID v4 room identifier.
    pub room: String,
    /// Canonical lowercase non-nil UUID v4 ticket. Redacted from [`fmt::Debug`].
    pub ticket: String,
    /// 64-character lowercase hex content release.
    pub content_release: String,
    /// Optional pinned `wss://` LAN endpoints. Empty when unused.
    pub lan_endpoints: Vec<String>,
    /// Optional 64-character lowercase hex SHA-256 of the LAN leaf certificate DER.
    pub tls_fingerprint: Option<String>,
}

impl RoomInvitation {
    /// Build an invitation with no LAN material.
    pub fn new(
        count: u8,
        room: impl Into<String>,
        ticket: impl Into<String>,
        content_release: impl Into<String>,
    ) -> Result<Self, InvitationError> {
        let invitation = Self {
            count,
            room: room.into(),
            ticket: ticket.into(),
            content_release: content_release.into(),
            lan_endpoints: Vec::new(),
            tls_fingerprint: None,
        };
        invitation.validate()?;
        Ok(invitation)
    }

    /// Attach optional LAN endpoints and a leaf fingerprint, then revalidate.
    pub fn with_lan(
        mut self,
        lan_endpoints: Vec<String>,
        tls_fingerprint: Option<String>,
    ) -> Result<Self, InvitationError> {
        self.lan_endpoints = lan_endpoints;
        self.tls_fingerprint = tls_fingerprint;
        self.validate()?;
        Ok(self)
    }

    /// Fail closed on every field. Call after mutating public fields.
    pub fn validate(&self) -> Result<(), InvitationError> {
        validate_seat_count(self.count)?;
        validate_room_id(&self.room)?;
        validate_ticket_id(&self.ticket)?;
        validate_content_release(&self.content_release)?;
        validate_lan_endpoints(&self.lan_endpoints)?;
        match self.tls_fingerprint.as_deref() {
            Some(fingerprint) => validate_tls_fingerprint(fingerprint)?,
            None if !self.lan_endpoints.is_empty() => {
                return Err(InvitationError::MissingFingerprint);
            }
            None => {}
        }
        Ok(())
    }
}

impl fmt::Debug for RoomInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomInvitation")
            .field("count", &self.count)
            .field("room", &self.room)
            .field("ticket", &REDACTED_TICKET)
            .field("content_release", &self.content_release)
            .field("lan_endpoints", &self.lan_endpoints)
            .field("tls_fingerprint", &self.tls_fingerprint)
            .finish()
    }
}

/// Seat count must be in `2..=8`.
pub fn validate_seat_count(count: u8) -> Result<(), InvitationError> {
    if (MIN_SEATS..=MAX_SEATS).contains(&count) {
        Ok(())
    } else {
        Err(InvitationError::InvalidCount)
    }
}

/// Canonical lowercase non-nil UUID v4 room identifier.
pub fn validate_room_id(room: &str) -> Result<(), InvitationError> {
    validate_uuid_v4(room).map_err(|_| InvitationError::InvalidRoom)
}

/// Canonical lowercase non-nil UUID v4 ticket identifier.
pub fn validate_ticket_id(ticket: &str) -> Result<(), InvitationError> {
    validate_uuid_v4(ticket).map_err(|_| InvitationError::InvalidTicket)
}

/// Content release is exactly 64 lowercase hex digits.
pub fn validate_content_release(release: &str) -> Result<(), InvitationError> {
    if is_canonical_sha256_hex(release) {
        Ok(())
    } else {
        Err(InvitationError::InvalidRelease)
    }
}

/// TLS SHA-256 leaf DER fingerprint is exactly 64 lowercase hex digits.
pub fn validate_tls_fingerprint(fingerprint: &str) -> Result<(), InvitationError> {
    if is_canonical_sha256_hex(fingerprint) {
        Ok(())
    } else {
        Err(InvitationError::InvalidFingerprint)
    }
}

/// Optional LAN endpoints: bounded, unique, canonical `wss://` URLs.
pub fn validate_lan_endpoints(endpoints: &[String]) -> Result<(), InvitationError> {
    if endpoints.len() > MAX_LAN_ENDPOINTS {
        return Err(InvitationError::TooManyLanEndpoints);
    }
    for (index, endpoint) in endpoints.iter().enumerate() {
        validate_lan_endpoint(endpoint)?;
        if endpoints[..index].iter().any(|seen| seen == endpoint) {
            return Err(InvitationError::InvalidLanEndpoint);
        }
    }
    Ok(())
}

/// One LAN endpoint: lowercase `wss://`, host, optional port, optional path.
/// Credentials, query strings, fragments, and non-`wss` schemes fail closed.
pub fn validate_lan_endpoint(endpoint: &str) -> Result<(), InvitationError> {
    parse_lan_endpoint(endpoint).map(|_| ())
}

fn validate_uuid_v4(value: &str) -> Result<(), ()> {
    if value == NIL_UUID {
        return Err(());
    }
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(());
    }
    for (i, b) in bytes.iter().copied().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return Err(());
                }
            }
            14 => {
                if b != b'4' {
                    return Err(());
                }
            }
            19 => {
                if !matches!(b, b'8' | b'9' | b'a' | b'b') {
                    return Err(());
                }
            }
            _ => {
                if !is_lower_hex(b) {
                    return Err(());
                }
            }
        }
    }
    Ok(())
}

fn is_canonical_sha256_hex(value: &str) -> bool {
    value.len() == CONTENT_RELEASE_HEX_LEN && value.bytes().all(is_lower_hex)
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

struct ParsedLanEndpoint;

fn parse_lan_endpoint(url: &str) -> Result<ParsedLanEndpoint, InvitationError> {
    if url.is_empty()
        || url.len() > MAX_LAN_ENDPOINT_CHARS
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    let rest = url
        .strip_prefix("wss://")
        .ok_or(InvitationError::InvalidLanEndpoint)?;
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    if authority.is_empty() {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    if let Some(path) = path {
        validate_lan_path(path)?;
    }
    parse_authority(authority)?;
    Ok(ParsedLanEndpoint)
}

fn validate_lan_path(path: &str) -> Result<(), InvitationError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains('?')
        || path.contains('#')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    Ok(())
}

fn parse_authority(authority: &str) -> Result<(), InvitationError> {
    if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or(InvitationError::InvalidLanEndpoint)?;
        let host = &authority[1..end];
        if !is_canonical_ipv6(host) {
            return Err(InvitationError::InvalidLanEndpoint);
        }
        let after = &authority[end + 1..];
        if after.is_empty() {
            return Ok(());
        }
        let port = after
            .strip_prefix(':')
            .ok_or(InvitationError::InvalidLanEndpoint)?;
        return parse_port(port);
    }
    if authority.contains(']') || authority.matches(':').count() > 1 {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, text)) => (host, Some(text)),
        None => (authority, None),
    };
    if host.is_empty() || !(is_canonical_ipv4(host) || is_canonical_hostname(host)) {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    if let Some(port) = port {
        parse_port(port)?;
    }
    Ok(())
}

fn parse_port(text: &str) -> Result<(), InvitationError> {
    if text.is_empty() || text.as_bytes()[0] == b'0' || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    let port: u16 = text
        .parse()
        .map_err(|_| InvitationError::InvalidLanEndpoint)?;
    if port == 0 {
        return Err(InvitationError::InvalidLanEndpoint);
    }
    Ok(())
}

fn is_canonical_ipv4(host: &str) -> bool {
    host.parse::<Ipv4Addr>()
        .ok()
        .is_some_and(|addr| addr.to_string() == host)
}

fn is_canonical_ipv6(host: &str) -> bool {
    host.parse::<Ipv6Addr>()
        .ok()
        .is_some_and(|addr| addr.to_string() == host)
}

fn is_canonical_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return false;
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !is_lower_alnum(first) || !is_lower_alnum(last) {
            return false;
        }
        bytes
            .iter()
            .all(|b| is_lower_alnum(*b) || *b == b'-')
    })
}

fn is_lower_alnum(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'z')
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const TICKET: &str = "123e4567-e89b-42d3-a456-426614174000";
    const RELEASE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const FINGERPRINT: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn valid() -> RoomInvitation {
        RoomInvitation::new(2, ROOM, TICKET, RELEASE).unwrap()
    }

    #[test]
    fn accepts_seat_count_boundaries() {
        assert!(RoomInvitation::new(2, ROOM, TICKET, RELEASE).is_ok());
        assert!(RoomInvitation::new(8, ROOM, TICKET, RELEASE).is_ok());
        assert_eq!(
            RoomInvitation::new(1, ROOM, TICKET, RELEASE).unwrap_err(),
            InvitationError::InvalidCount
        );
        assert_eq!(
            RoomInvitation::new(9, ROOM, TICKET, RELEASE).unwrap_err(),
            InvitationError::InvalidCount
        );
        assert_eq!(
            RoomInvitation::new(0, ROOM, TICKET, RELEASE).unwrap_err(),
            InvitationError::InvalidCount
        );
    }

    #[test]
    fn requires_canonical_non_nil_uuid_v4_identifiers() {
        assert!(validate_room_id(ROOM).is_ok());
        assert!(validate_ticket_id(TICKET).is_ok());
        assert_eq!(
            validate_room_id("00000000-0000-0000-0000-000000000000"),
            Err(InvitationError::InvalidRoom)
        );
        assert_eq!(
            validate_ticket_id("00000000-0000-0000-0000-000000000000"),
            Err(InvitationError::InvalidTicket)
        );
        assert_eq!(
            validate_room_id("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"),
            Err(InvitationError::InvalidRoom)
        );
        assert_eq!(
            validate_ticket_id("123E4567-E89B-42D3-A456-426614174000"),
            Err(InvitationError::InvalidTicket)
        );
        assert_eq!(
            validate_room_id("aaaaaaaa-bbbb-1ccc-8ddd-eeeeeeeeeeee"),
            Err(InvitationError::InvalidRoom)
        );
        assert_eq!(
            validate_ticket_id("123e4567-e89b-42d3-c456-426614174000"),
            Err(InvitationError::InvalidTicket)
        );
        assert_eq!(
            validate_room_id("aaaaaaaabbbb4ccc8dddeeeeeeeeeeee"),
            Err(InvitationError::InvalidRoom)
        );
        assert_eq!(
            validate_ticket_id("{123e4567-e89b-42d3-a456-426614174000}"),
            Err(InvitationError::InvalidTicket)
        );
        assert_eq!(
            validate_room_id("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee"),
            Err(InvitationError::InvalidRoom)
        );
        assert_eq!(
            RoomInvitation::new(2, "table", TICKET, RELEASE).unwrap_err(),
            InvitationError::InvalidRoom
        );
        assert_eq!(
            RoomInvitation::new(2, ROOM, "seat-grant", RELEASE).unwrap_err(),
            InvitationError::InvalidTicket
        );
    }

    #[test]
    fn requires_64_char_lowercase_hex_content_release() {
        assert!(validate_content_release(RELEASE).is_ok());
        assert_eq!(
            validate_content_release("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),
            Err(InvitationError::InvalidRelease)
        );
        assert_eq!(
            validate_content_release("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde"),
            Err(InvitationError::InvalidRelease)
        );
        assert_eq!(
            validate_content_release("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"),
            Err(InvitationError::InvalidRelease)
        );
        assert_eq!(
            validate_content_release("grid-release"),
            Err(InvitationError::InvalidRelease)
        );
        assert_eq!(
            validate_content_release(""),
            Err(InvitationError::InvalidRelease)
        );
        assert_eq!(
            RoomInvitation::new(2, ROOM, TICKET, "not-a-digest").unwrap_err(),
            InvitationError::InvalidRelease
        );
    }

    #[test]
    fn optional_lan_endpoints_and_fingerprint() {
        let plain = valid();
        assert!(plain.lan_endpoints.is_empty());
        assert!(plain.tls_fingerprint.is_none());
        assert!(plain.validate().is_ok());

        let with_pin_only = valid()
            .with_lan(Vec::new(), Some(FINGERPRINT.to_string()))
            .unwrap();
        assert_eq!(with_pin_only.tls_fingerprint.as_deref(), Some(FINGERPRINT));

        let lan = valid()
            .with_lan(
                vec![
                    "wss://10.0.0.8:4433/room".into(),
                    "wss://lan-host.local/room".into(),
                    "wss://[fe80::1]:4433/room".into(),
                ],
                Some(FINGERPRINT.to_string()),
            )
            .unwrap();
        assert_eq!(lan.lan_endpoints.len(), 3);

        assert_eq!(
            valid()
                .with_lan(vec!["wss://10.0.0.8:4433/room".into()], None)
                .unwrap_err(),
            InvitationError::MissingFingerprint
        );
        assert_eq!(
            valid()
                .with_lan(
                    vec!["wss://10.0.0.8:4433/room".into()],
                    Some("FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210".into()),
                )
                .unwrap_err(),
            InvitationError::InvalidFingerprint
        );
        assert_eq!(
            validate_tls_fingerprint("abc"),
            Err(InvitationError::InvalidFingerprint)
        );
        assert!(validate_lan_endpoint("wss://10.0.0.8:4433/room").is_ok());
        assert!(validate_lan_endpoint("wss://10.0.0.8").is_ok());
        assert_eq!(
            validate_lan_endpoint("ws://10.0.0.8:4433/room"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("https://10.0.0.8:4433/room"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("grid://join/room"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("WSS://10.0.0.8:4433/room"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("wss://user:pass@10.0.0.8:4433/room"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("wss://10.0.0.8:4433/room?ticket=1"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("wss://10.0.0.8:4433/room#frag"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            validate_lan_endpoint("wss://LAN-HOST.local/room"),
            Err(InvitationError::InvalidLanEndpoint)
        );
        assert_eq!(
            valid()
                .with_lan(
                    vec![
                        "wss://10.0.0.8:4433/room".into(),
                        "wss://10.0.0.8:4433/room".into(),
                    ],
                    Some(FINGERPRINT.to_string()),
                )
                .unwrap_err(),
            InvitationError::InvalidLanEndpoint
        );
        let too_many = (0..=MAX_LAN_ENDPOINTS)
            .map(|i| format!("wss://10.0.0.{i}:4433/room"))
            .collect::<Vec<_>>();
        assert_eq!(
            valid()
                .with_lan(too_many, Some(FINGERPRINT.to_string()))
                .unwrap_err(),
            InvitationError::TooManyLanEndpoints
        );
    }

    #[test]
    fn debug_redacts_ticket_secret() {
        let invitation = valid()
            .with_lan(
                vec!["wss://10.0.0.8:4433/room".into()],
                Some(FINGERPRINT.to_string()),
            )
            .unwrap();
        let debug = format!("{invitation:?}");
        let pretty = format!("{invitation:#?}");
        assert!(!debug.contains(TICKET));
        assert!(!pretty.contains(TICKET));
        assert!(debug.contains(REDACTED_TICKET));
        assert!(pretty.contains(REDACTED_TICKET));
        assert!(debug.contains(ROOM));
        assert!(debug.contains(RELEASE));
        assert!(!debug.contains("ticket: \"123e4567"));
        assert_eq!(InvitationError::InvalidTicket.to_string(), "invalid ticket");
        assert!(!InvitationError::InvalidTicket.to_string().contains(TICKET));
    }
}
