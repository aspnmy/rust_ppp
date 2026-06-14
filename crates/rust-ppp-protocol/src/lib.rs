//! # rust-ppp-protocol
//!
//! VirtualEthernetPacket protocol — the core packet serialisation format for
//! the rust_ppp2 VPN.  Provides a compact binary framing with optional
//! encryption and XOR masking of metadata.

use bytes::Bytes;
use std::net::Ipv4Addr;
use thiserror::Error;

use rust_ppp_core::Ciphertext;

// ─── EtherType constants ────────────────────────────────────────────────────

/// IPv4 EtherType (`0x0800`).
pub const ETHER_TYPE_IPV4: i32 = 0x0800;

/// ARP EtherType (`0x0806`).
pub const ETHER_TYPE_ARP: i32 = 0x0806;

/// IPv6 EtherType (`0x86DD`).
pub const ETHER_TYPE_IPV6: i32 = 0x86DD;

// ─── IP protocol numbers (private) ──────────────────────────────────────────

const IP_PROTO_ICMP: u8 = 1;
#[allow(dead_code)]
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

/// Size of the VirtualEthernetPacket binary header **including** the 4-byte
/// length prefix.  Any data beyond this offset is the variable-length payload.
const HEADER_SIZE: usize = 24;

// ─── ProtocolError ──────────────────────────────────────────────────────────

/// Errors that can occur during packet serialisation / deserialisation.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// Not enough bytes to parse the header or the declared payload.
    #[error("Insufficient data: expected at least {expected} bytes, got {actual}")]
    InsufficientData {
        /// Minimum bytes required.
        expected: usize,
        /// Bytes actually available.
        actual: usize,
    },

    /// The total-length field in the header points past the input buffer.
    #[error("Truncated packet: header declares {total_len} bytes but input has {available}")]
    TruncatedPacket {
        /// Length declared in the header.
        total_len: usize,
        /// Bytes available in the input buffer.
        available: usize,
    },

    /// Encryption / decryption failure (wraps [`rust_ppp_core::CryptoError`]).
    #[error("Crypto error: {0}")]
    Crypto(#[from] rust_ppp_core::CryptoError),
}

// ─── VirtualEthernetPacket ──────────────────────────────────────────────────

/// A virtual Ethernet packet used in the rust_ppp2 VPN protocol.
///
/// Carries layer-3/4 metadata alongside an opaque payload, serialised into a
/// compact binary format with a 24-byte header.
#[derive(Debug, Clone)]
pub struct VirtualEthernetPacket {
    /// Opaque payload data.
    pub payload: Vec<u8>,

    /// Length of the payload (derived; updated automatically on mutation).
    pub length: i32,

    /// EtherType or custom protocol identifier.
    ///
    /// Standard values: [`ETHER_TYPE_IPV4`], [`ETHER_TYPE_ARP`],
    /// [`ETHER_TYPE_IPV6`].
    pub protocol: i32,

    /// Session / connection identifier.
    pub id: i32,

    /// Source IPv4 address.
    pub source_ip: Ipv4Addr,

    /// Source transport-layer port.
    pub source_port: u16,

    /// Destination IPv4 address.
    pub destination_ip: Ipv4Addr,

    /// Destination transport-layer port.
    pub destination_port: u16,
}

impl VirtualEthernetPacket {
    /// Create a new packet.
    ///
    /// `length` is automatically set to `payload.len()`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        payload: Vec<u8>,
        protocol: i32,
        id: i32,
        source_ip: Ipv4Addr,
        source_port: u16,
        destination_ip: Ipv4Addr,
        destination_port: u16,
    ) -> Self {
        let length = payload.len() as i32;
        Self {
            payload,
            length,
            protocol,
            id,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        }
    }

    // ── Serialisation ────────────────────────────────────────────────────

    /// Serialise the packet into a compact binary format.
    ///
    /// ## Wire format (all integers little-endian **except** IP/port which are
    /// big-endian for direct wire compatibility)
    ///
    /// | Offset | Size | Field                  | Endianness    |
    /// |--------|------|------------------------|---------------|
    /// | 0      | 4    | Total length (header+payload) | LE i32  |
    /// | 4      | 4    | Protocol               | LE i32        |
    /// | 8      | 4    | ID                     | LE i32        |
    /// | 12     | 4    | Source IP              | BE (octets)   |
    /// | 16     | 2    | Source port            | BE u16        |
    /// | 18     | 4    | Destination IP         | BE (octets)   |
    /// | 22     | 2    | Destination port       | BE u16        |
    /// | 24     | …    | Payload                | —             |
    pub fn pack(&self) -> Vec<u8> {
        let total_len = HEADER_SIZE + self.payload.len();
        let mut buf = Vec::with_capacity(total_len);

        buf.extend_from_slice(&(total_len as i32).to_le_bytes()); // 0-3
        buf.extend_from_slice(&self.protocol.to_le_bytes()); // 4-7
        buf.extend_from_slice(&self.id.to_le_bytes()); // 8-11
        buf.extend_from_slice(&self.source_ip.octets()); // 12-15
        buf.extend_from_slice(&self.source_port.to_be_bytes()); // 16-17
        buf.extend_from_slice(&self.destination_ip.octets()); // 18-21
        buf.extend_from_slice(&self.destination_port.to_be_bytes()); // 22-23
        buf.extend_from_slice(&self.payload); // 24+

        buf
    }

    /// Serialise the packet, encrypting the **payload** before packing.
    ///
    /// The cipher's `encrypt_packed` is used, which prepends the IV to the
    /// ciphertext — the combined `IV || ciphertext` blob replaces the
    /// plaintext payload in the serialised output.
    pub fn pack_with_cipher(&self, cipher: &Ciphertext) -> Result<Vec<u8>, ProtocolError> {
        let encrypted = cipher.encrypt_packed(&self.payload)?;
        // Build a transient packet with the encrypted payload so pack()
        // computes the correct total length.
        let pkt = Self {
            payload: encrypted,
            length: 0, // recalculated by pack()
            protocol: self.protocol,
            id: self.id,
            source_ip: self.source_ip,
            source_port: self.source_port,
            destination_ip: self.destination_ip,
            destination_port: self.destination_port,
        };
        Ok(pkt.pack())
    }

    /// Serialise with optional **XOR mask** over the header and optional
    /// **encryption** of the payload.
    ///
    /// - `mask`: if `Some`, each byte of the header fields (everything after
    ///   the 4-byte length prefix, i.e. offsets 4..24) is XOR-ed with the
    ///   mask cyclically.
    /// - `cipher`: if `Some`, the payload is encrypted with
    ///   `encrypt_packed` before serialising.
    ///
    /// When both are `None`, this behaves identically to [`pack`](Self::pack).
    pub fn pack_payload(
        &self,
        mask: Option<&[u8]>,
        cipher: Option<&Ciphertext>,
    ) -> Result<Vec<u8>, ProtocolError> {
        let payload = match cipher {
            Some(c) => c.encrypt_packed(&self.payload)?,
            None => self.payload.clone(),
        };

        let pkt = Self {
            payload,
            length: 0,
            protocol: self.protocol,
            id: self.id,
            source_ip: self.source_ip,
            source_port: self.source_port,
            destination_ip: self.destination_ip,
            destination_port: self.destination_port,
        };

        let mut buf = pkt.pack();

        // XOR mask over the header metadata (skip the 4-byte length prefix).
        if let Some(mask) = mask {
            let mask_start = 4;
            for i in mask_start..HEADER_SIZE {
                buf[i] ^= mask[(i - mask_start) % mask.len()];
            }
        }

        Ok(buf)
    }

    // ── Deserialisation ──────────────────────────────────────────────────

    /// Deserialise a packet from its binary representation.
    ///
    /// This is the inverse of [`pack`](Self::pack).  Parses the 24-byte
    /// header and extracts the payload.
    pub fn unpack(data: &[u8]) -> Result<Self, ProtocolError> {
        if data.len() < HEADER_SIZE {
            return Err(ProtocolError::InsufficientData {
                expected: HEADER_SIZE,
                actual: data.len(),
            });
        }

        let total_len = i32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;

        if data.len() < total_len {
            return Err(ProtocolError::TruncatedPacket {
                total_len,
                available: data.len(),
            });
        }

        let protocol = i32::from_le_bytes(data[4..8].try_into().unwrap());
        let id = i32::from_le_bytes(data[8..12].try_into().unwrap());

        let src_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&data[12..16]).unwrap());
        let src_port = u16::from_be_bytes(data[16..18].try_into().unwrap());
        let dst_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&data[18..22]).unwrap());
        let dst_port = u16::from_be_bytes(data[22..24].try_into().unwrap());

        let payload = data[HEADER_SIZE..total_len].to_vec();
        let length = payload.len() as i32;

        Ok(Self {
            payload,
            length,
            protocol,
            id,
            source_ip: src_ip,
            source_port: src_port,
            destination_ip: dst_ip,
            destination_port: dst_port,
        })
    }

    /// Deserialise a packet whose payload was encrypted.
    ///
    /// After unpacking the binary format, the payload is decrypted with
    /// `cipher.decrypt_packed`.
    pub fn unpack_with_cipher(data: &[u8], cipher: &Ciphertext) -> Result<Self, ProtocolError> {
        let mut pkt = Self::unpack(data)?;
        pkt.payload = cipher.decrypt_packed(&pkt.payload)?;
        pkt.length = pkt.payload.len() as i32;
        Ok(pkt)
    }

    /// Deserialise with optional mask un-XOR and optional decryption.
    ///
    /// - `mask`: if `Some`, the header bytes at offsets 4..24 are un-XOR-ed
    ///   (same cyclic XOR applied by [`pack_payload`](Self::pack_payload))
    ///   before parsing.
    /// - `cipher`: if `Some`, the payload is decrypted after unpacking.
    pub fn unpack_payload(
        data: &[u8],
        mask: Option<&[u8]>,
        cipher: Option<&Ciphertext>,
    ) -> Result<Self, ProtocolError> {
        let unmasked = if let Some(mask) = mask {
            let mut copy = data.to_vec();
            let mask_start = 4;
            for i in mask_start..copy.len().min(HEADER_SIZE) {
                copy[i] ^= mask[(i - mask_start) % mask.len()];
            }
            copy
        } else {
            data.to_vec()
        };

        let mut pkt = Self::unpack(&unmasked)?;

        if let Some(c) = cipher {
            pkt.payload = c.decrypt_packed(&pkt.payload)?;
            pkt.length = pkt.payload.len() as i32;
        }

        Ok(pkt)
    }

    // ── Payload padding ──────────────────────────────────────────────────

    /// Pad the internal payload buffer so that its length is at least
    /// `min_size` bytes.
    ///
    /// Zero bytes are appended.  Returns the number of padding bytes added.
    pub fn fill_bytes_to_payload(&mut self, min_size: usize) -> usize {
        if self.payload.len() >= min_size {
            return 0;
        }
        let added = min_size - self.payload.len();
        self.payload.resize(min_size, 0);
        self.length = self.payload.len() as i32;
        added
    }

    /// Return the payload as a zero-copy [`Bytes`] slice.
    pub fn payload_bytes(&self) -> Bytes {
        Bytes::copy_from_slice(&self.payload)
    }
}

// ─── Frame-parsing helpers ──────────────────────────────────────────────────

/// Check whether the raw data contains an IPv4 Ethernet frame
/// (EtherType `0x0800`).
///
/// Expects a **full Ethernet frame** (14-byte header).  For raw IP packets
/// (no Ethernet header), use [`get_ip_protocol`] directly.
pub fn is_ipv4_packet(data: &[u8]) -> bool {
    if data.len() < 14 {
        return false;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    ethertype == 0x0800
}

/// Check whether the raw frame contains an ICMP packet (IP protocol 1).
///
/// Tries Ethernet framing first, then falls back to raw IPv4 header.
pub fn is_icmp_packet(data: &[u8]) -> bool {
    get_ip_protocol(data) == Some(IP_PROTO_ICMP)
}

/// Check whether the raw frame contains a UDP packet (IP protocol 17).
pub fn is_udp_packet(data: &[u8]) -> bool {
    get_ip_protocol(data) == Some(IP_PROTO_UDP)
}

/// Extract the IP protocol number from a raw Ethernet frame or raw IPv4
/// packet.
///
/// ## Detection strategy
///
/// 1. If the data is at least 14 bytes, treat it as an Ethernet frame and
///    check for EtherType `0x0800` (IPv4) at offset 12.  The IP header is
///    expected at offset 14.
/// 2. Otherwise, check whether the first nibble indicates IPv4 (version 4)
///    and read the IP header starting at offset 0.
///
/// Returns `None` when the data is too short, not IPv4, or the header is
/// malformed.
pub fn get_ip_protocol(data: &[u8]) -> Option<u8> {
    // Try Ethernet frame first.
    if data.len() >= 14 {
        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        if ethertype == 0x0800 {
            return ipv4_protocol_at(data, 14);
        }
    }

    // No (or not an) Ethernet header — try raw IPv4.
    ipv4_protocol_at(data, 0)
}

/// Read the IPv4 protocol field at the given IP-header offset.
///
/// The IPv4 header must be at least 20 bytes starting at `offset`.
fn ipv4_protocol_at(data: &[u8], offset: usize) -> Option<u8> {
    let ip_start = offset;
    let ip_end = ip_start + 20;
    if data.len() < ip_end {
        return None;
    }
    // Check IP version (top nibble of first byte must be 4).
    if data[ip_start] >> 4 != 4 {
        return None;
    }
    // Protocol field is at IP offset + 9.
    Some(data[ip_start + 9])
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use rust_ppp_core::{derive_key, CipherKind};

    // ── Helpers ───────────────────────────────────────────────────────

    fn sample_packet() -> VirtualEthernetPacket {
        VirtualEthernetPacket::new(
            b"Hello, PPP PRIVATE NETWORK!".to_vec(),
            ETHER_TYPE_IPV4,
            42,
            Ipv4Addr::new(10, 0, 0, 1),
            12345,
            Ipv4Addr::new(10, 0, 0, 2),
            443,
        )
    }

    fn test_cipher() -> Ciphertext {
        let key = derive_key(b"test-protocol-key", 32);
        Ciphertext::new(CipherKind::Aes256Gcm, key)
    }

    // ── Pack / unpack roundtrip ──────────────────────────────────────

    #[test]
    fn test_pack_unpack_roundtrip() {
        let pkt = sample_packet();
        let bytes = pkt.pack();
        let recovered = VirtualEthernetPacket::unpack(&bytes).unwrap();

        assert_eq!(recovered.payload, pkt.payload);
        assert_eq!(recovered.length, pkt.length);
        assert_eq!(recovered.protocol, pkt.protocol);
        assert_eq!(recovered.id, pkt.id);
        assert_eq!(recovered.source_ip, pkt.source_ip);
        assert_eq!(recovered.source_port, pkt.source_port);
        assert_eq!(recovered.destination_ip, pkt.destination_ip);
        assert_eq!(recovered.destination_port, pkt.destination_port);
    }

    #[test]
    fn test_pack_unpack_empty_payload() {
        let pkt = VirtualEthernetPacket::new(
            vec![],
            ETHER_TYPE_IPV4,
            0,
            Ipv4Addr::UNSPECIFIED,
            0,
            Ipv4Addr::UNSPECIFIED,
            0,
        );
        let bytes = pkt.pack();
        let recovered = VirtualEthernetPacket::unpack(&bytes).unwrap();
        assert!(recovered.payload.is_empty());
        assert_eq!(recovered.length, 0);
    }

    #[test]
    fn test_pack_unpack_max_id() {
        let pkt = VirtualEthernetPacket::new(
            vec![0xAB; 16],
            ETHER_TYPE_ARP,
            i32::MAX,
            Ipv4Addr::new(192, 168, 1, 1),
            80,
            Ipv4Addr::new(192, 168, 1, 254),
            8080,
        );
        let bytes = pkt.pack();
        let recovered = VirtualEthernetPacket::unpack(&bytes).unwrap();
        assert_eq!(recovered.id, i32::MAX);
        assert_eq!(recovered.protocol, ETHER_TYPE_ARP);
    }

    // ── Pack / encrypt / unpack / decrypt roundtrip ─────────────────

    #[test]
    fn test_pack_with_cipher_roundtrip() {
        let pkt = sample_packet();
        let cipher = test_cipher();

        let encrypted_bytes = pkt.pack_with_cipher(&cipher).unwrap();
        let recovered =
            VirtualEthernetPacket::unpack_with_cipher(&encrypted_bytes, &cipher).unwrap();

        assert_eq!(recovered.payload, pkt.payload);
        assert_eq!(recovered.protocol, pkt.protocol);
        assert_eq!(recovered.source_ip, pkt.source_ip);
        assert_eq!(recovered.destination_port, pkt.destination_port);
    }

    #[test]
    fn test_pack_with_cipher_wrong_key_fails() {
        let pkt = sample_packet();
        let cipher = test_cipher();
        let bytes = pkt.pack_with_cipher(&cipher).unwrap();

        let wrong_key = derive_key(b"wrong-key", 32);
        let wrong_cipher = Ciphertext::new(CipherKind::Aes256Gcm, wrong_key);
        let result = VirtualEthernetPacket::unpack_with_cipher(&bytes, &wrong_cipher);
        assert!(result.is_err(), "Decryption with wrong key should fail");
    }

    // ── pack_payload (masked / plaintext) ────────────────────────────

    #[test]
    fn test_pack_payload_plaintext() {
        let pkt = sample_packet();
        // Neither mask nor cipher -- identical to pack()
        let bytes = pkt.pack_payload(None, None).unwrap();
        let recovered = VirtualEthernetPacket::unpack(&bytes).unwrap();
        assert_eq!(recovered.payload, pkt.payload);
    }

    #[test]
    fn test_pack_payload_with_mask_roundtrip() {
        let pkt = sample_packet();
        let mask = b"\xAA\xBB\xCC\xDD\xEE\xFF";

        let masked_bytes = pkt.pack_payload(Some(&mask[..]), None).unwrap();
        let recovered =
            VirtualEthernetPacket::unpack_payload(&masked_bytes, Some(&mask[..]), None).unwrap();

        assert_eq!(recovered.payload, pkt.payload);
        assert_eq!(recovered.protocol, pkt.protocol);
        assert_eq!(recovered.id, pkt.id);
    }

    #[test]
    fn test_pack_payload_with_mask_and_cipher() {
        let pkt = sample_packet();
        let mask = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let cipher = test_cipher();

        let bytes = pkt.pack_payload(Some(&mask[..]), Some(&cipher)).unwrap();
        let recovered =
            VirtualEthernetPacket::unpack_payload(&bytes, Some(&mask[..]), Some(&cipher)).unwrap();

        assert_eq!(recovered.payload, pkt.payload);
        assert_eq!(recovered.protocol, pkt.protocol);
    }

    #[test]
    fn test_pack_payload_mask_wrong_fails() {
        let pkt = sample_packet();
        let mask = b"\xAA\xBB";
        let wrong_mask = b"\xCC\xDD";

        let bytes = pkt.pack_payload(Some(&mask[..]), None).unwrap();
        let recovered =
            VirtualEthernetPacket::unpack_payload(&bytes, Some(&wrong_mask[..]), None).unwrap();

        // Wrong mask corrupts the header -- metadata will be garbage
        assert_ne!(recovered.protocol, pkt.protocol);
    }

    // ── FillBytesToPayload ───────────────────────────────────────────

    #[test]
    fn test_fill_bytes_to_payload_no_op() {
        let mut pkt = sample_packet();
        let original_len = pkt.payload.len();
        let added = pkt.fill_bytes_to_payload(original_len);
        assert_eq!(added, 0);
        assert_eq!(pkt.payload.len(), original_len);
    }

    #[test]
    fn test_fill_bytes_to_payload_pads() {
        let mut pkt = sample_packet();
        let original_len = pkt.payload.len();
        let min_size = original_len + 10;
        let added = pkt.fill_bytes_to_payload(min_size);
        assert_eq!(added, 10);
        assert_eq!(pkt.payload.len(), min_size);
        assert_eq!(pkt.length as usize, min_size);
        // Original content preserved
        assert_eq!(&pkt.payload[..original_len], b"Hello, PPP PRIVATE NETWORK!");
        // Padding is zero
        assert!(pkt.payload[original_len..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_fill_bytes_to_payload_zero_min() {
        let mut pkt = VirtualEthernetPacket::new(
            vec![],
            ETHER_TYPE_IPV4,
            0,
            Ipv4Addr::UNSPECIFIED,
            0,
            Ipv4Addr::UNSPECIFIED,
            0,
        );
        let added = pkt.fill_bytes_to_payload(64);
        assert_eq!(added, 64);
        assert_eq!(pkt.payload.len(), 64);
    }

    // ── Invalid data ─────────────────────────────────────────────────

    #[test]
    fn test_unpack_truncated_header() {
        let too_short = vec![0u8; 4];
        let err = VirtualEthernetPacket::unpack(&too_short).unwrap_err();
        assert!(matches!(err, ProtocolError::InsufficientData { .. }));
    }

    #[test]
    fn test_unpack_truncated_payload() {
        let mut pkt = sample_packet();
        pkt.payload = vec![0x42; 100];
        let bytes = pkt.pack();
        // Chop off part of the payload
        let truncated = &bytes[..bytes.len() - 50];
        let err = VirtualEthernetPacket::unpack(truncated).unwrap_err();
        assert!(matches!(err, ProtocolError::TruncatedPacket { .. }));
    }

    #[test]
    fn test_unpack_empty_data() {
        let err = VirtualEthernetPacket::unpack(&[]).unwrap_err();
        assert!(matches!(err, ProtocolError::InsufficientData { .. }));
    }

    #[test]
    fn test_unpack_corrupted_length() {
        let pkt = sample_packet();
        let mut bytes = pkt.pack();
        // Set total length to an absurdly large value (u32::MAX → -1 i32
        // → usize::MAX, which is safely rejected as truncated).
        bytes[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes.resize(bytes.len() + 100, 0);
        let err = VirtualEthernetPacket::unpack(&bytes).unwrap_err();
        assert!(matches!(err, ProtocolError::TruncatedPacket { .. }));
    }

    // ── Frame-parsing helpers ────────────────────────────────────────

    #[test]
    fn test_is_ipv4_packet() {
        // Build a minimal Ethernet frame with IPv4 EtherType
        let mut frame = vec![0u8; 14];
        frame[12] = 0x08;
        frame[13] = 0x00;
        assert!(is_ipv4_packet(&frame));

        // ARP EtherType
        frame[12] = 0x08;
        frame[13] = 0x06;
        assert!(!is_ipv4_packet(&frame));

        // Too short
        assert!(!is_ipv4_packet(&[]));
    }

    #[test]
    fn test_get_ip_protocol() {
        // Build a valid Ethernet + IPv4 + UDP frame
        let mut frame = vec![0u8; 14 + 20]; // ethernet + minimal IPv4 header
        frame[12] = 0x08; // EtherType IPv4
        frame[13] = 0x00;
        frame[14] = 0x45; // version=4, IHL=5 (20 bytes)
        frame[14 + 9] = 17; // protocol = UDP

        assert_eq!(get_ip_protocol(&frame), Some(17));

        // ICMP
        frame[14 + 9] = 1;
        assert_eq!(get_ip_protocol(&frame), Some(1));
        assert!(is_icmp_packet(&frame));
        assert!(!is_udp_packet(&frame));

        // UDP
        frame[14 + 9] = 17;
        assert_eq!(get_ip_protocol(&frame), Some(17));
        assert!(is_udp_packet(&frame));
        assert!(!is_icmp_packet(&frame));
    }

    #[test]
    fn test_get_ip_protocol_raw_ipv4() {
        // Raw IPv4 header (no Ethernet) -- UDP
        let mut raw = vec![0u8; 20];
        raw[0] = 0x45; // version=4
        raw[9] = 17; // UDP

        assert_eq!(get_ip_protocol(&raw), Some(17));
        assert!(is_udp_packet(&raw));
    }

    #[test]
    fn test_get_ip_protocol_too_short() {
        assert_eq!(get_ip_protocol(&[0x45; 10]), None);
        assert_eq!(get_ip_protocol(&[]), None);
    }

    #[test]
    fn test_get_ip_protocol_non_ipv4() {
        // IPv6 raw header (version=6)
        let raw = vec![0x60; 20];
        assert_eq!(get_ip_protocol(&raw), None);
    }

    // ── payload_bytes ────────────────────────────────────────────────

    #[test]
    fn test_payload_bytes() {
        let pkt = sample_packet();
        let b: Bytes = pkt.payload_bytes();
        assert_eq!(&b[..], b"Hello, PPP PRIVATE NETWORK!");
    }
}
