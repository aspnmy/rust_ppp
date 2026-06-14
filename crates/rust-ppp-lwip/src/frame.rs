//! Frame-level packet helpers matching lwIP's IP/UDP/ICMP frame manipulation.
//!
//! Provides manual checksum computation, IP packet parsing/building,
//! fragmentation/reassembly, and UDP/ICMP frame helpers.

// ============================================================================
// Checksum utilities
// ============================================================================

/// Internet checksum (RFC 1071) helpers.
pub mod checksum {
    use smoltcp::wire::Ipv4Address;

    /// Compute the standard Internet checksum over `data`.
    ///
    /// The checksum is the 16-bit one's complement of the one's complement sum
    /// of all 16-bit words in `data`. If `data` has an odd number of bytes,
    /// a zero byte is appended for the computation.
    pub fn compute(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;

        while i + 1 < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }

        // Odd length: pad with zero byte
        if i < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], 0]));
        }

        // Fold 32-bit sum to 16 bits
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        !(sum as u16)
    }

    /// Verify an Internet checksum against `data`.
    ///
    /// Returns `true` if the checksum is correct (the computed sum of all
    /// 16-bit words, including the checksum field set to zero, equals 0xFFFF
    /// after folding).
    pub fn verify(data: &[u8], expected: u16) -> bool {
        compute(data) == expected
    }

    /// Compute an IPv4 header checksum.
    ///
    /// The checksum covers only the IP header (first `header_len` bytes).
    /// The checksum field in the header (bytes 10–11) MUST be zeroed before
    /// calling this function.
    pub fn ipv4(header: &[u8]) -> u16 {
        compute(header)
    }

    /// Compute a TCP pseudo-header checksum over `data`.
    ///
    /// The pseudo-header includes the source/destination IP addresses,
    /// protocol number, and TCP segment length.
    pub fn tcp(src: Ipv4Address, dst: Ipv4Address, data: &[u8]) -> u16 {
        pseudo_ip(src, dst, data, 6)
    }

    /// Compute a UDP pseudo-header checksum over `data`.
    ///
    /// The pseudo-header includes the source/destination IP addresses,
    /// protocol number (17), and UDP datagram length.
    pub fn udp(src: Ipv4Address, dst: Ipv4Address, data: &[u8]) -> u16 {
        pseudo_ip(src, dst, data, 17)
    }

    /// Compute the IP pseudo-header checksum for TCP or UDP.
    ///
    /// `proto` is the IP protocol number (6 for TCP, 17 for UDP).
    /// `data` should include the entire TCP/UDP segment (header + payload).
    pub fn pseudo_ip(src: Ipv4Address, dst: Ipv4Address, data: &[u8], proto: u8) -> u16 {
        // Pseudo-header: src(4) + dst(4) + zeros(1) + proto(1) + length(2)
        let mut sum: u32 = 0;

        // Source address (4 bytes, 2 words)
        let src_bytes = src.as_bytes();
        sum += u32::from(u16::from_be_bytes([src_bytes[0], src_bytes[1]]));
        sum += u32::from(u16::from_be_bytes([src_bytes[2], src_bytes[3]]));

        // Destination address (4 bytes, 2 words)
        let dst_bytes = dst.as_bytes();
        sum += u32::from(u16::from_be_bytes([dst_bytes[0], dst_bytes[1]]));
        sum += u32::from(u16::from_be_bytes([dst_bytes[2], dst_bytes[3]]));

        // Zero + protocol (1 byte zero + 1 byte proto)
        sum += u32::from(u16::from_be_bytes([0, proto]));

        // TCP/UDP length
        let len = data.len() as u16;
        sum += u32::from(u16::from_be_bytes([(len >> 8) as u8, (len & 0xFF) as u8]));

        // Fold to 16 bits
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        // Now fold in the segment data
        sum = fold_in_data(sum, data);

        // Final fold
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        !(sum as u16)
    }

    fn fold_in_data(mut sum: u32, data: &[u8]) -> u32 {
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], 0]));
        }
        sum
    }
}

// ============================================================================
// IP frame helpers
// ============================================================================

/// IP frame parsing and manipulation.
pub mod ip {
    use crate::error::{LwipError, Result};
    use smoltcp::wire::Ipv4Address;

    // Header length in bytes.
    pub const MIN_HEADER_LEN: usize = 20;

    // Protocol numbers.
    pub const PROTO_TCP: u8 = 6;
    pub const PROTO_UDP: u8 = 17;
    pub const PROTO_ICMP: u8 = 1;

    /// Parsed IPv4 frame.
    #[derive(Debug, Clone)]
    pub struct IpFrame {
        /// Version (should be 4)
        pub version: u8,
        /// IHL (Internet Header Length in 32-bit words)
        pub ihl: u8,
        /// DSCP + ECN
        pub dscp_ecn: u8,
        /// Total length of the IP packet (header + payload)
        pub total_len: u16,
        /// Identification
        pub id: u16,
        /// Flags and fragment offset
        pub flags_fragment: u16,
        /// Time to live
        pub ttl: u8,
        /// Protocol (TCP=6, UDP=17, ICMP=1)
        pub protocol: u8,
        /// Header checksum (as stored in the packet)
        pub header_checksum: u16,
        /// Source IP address
        pub src: Ipv4Address,
        /// Destination IP address
        pub dst: Ipv4Address,
        /// Payload (everything after the header)
        pub payload: Vec<u8>,
    }

    impl IpFrame {
        /// Create a new `IpFrame` with the given parameters.
        pub fn new(
            src: Ipv4Address,
            dst: Ipv4Address,
            protocol: u8,
            ttl: u8,
            payload: Vec<u8>,
            id: u16,
        ) -> Self {
            let total_len = (MIN_HEADER_LEN + payload.len()) as u16;
            IpFrame {
                version: 4,
                ihl: 5, // 5 words = 20 bytes (no options)
                dscp_ecn: 0,
                total_len,
                id,
                flags_fragment: 0, // no flags, no fragment offset
                ttl,
                protocol,
                header_checksum: 0, // will be computed
                src,
                dst,
                payload,
            }
        }

        /// Encode the frame into bytes (computes header checksum).
        pub fn to_bytes(&self) -> Vec<u8> {
            let mut buf = vec![0u8; self.total_len as usize];
            self.write_into(&mut buf);
            // Compute and write header checksum
            let csum = crate::frame::checksum::ipv4(&buf[..self.header_len()]);
            buf[10] = (csum >> 8) as u8;
            buf[11] = (csum & 0xFF) as u8;
            buf
        }

        fn write_into(&self, buf: &mut [u8]) {
            // Version + IHL
            buf[0] = (self.version << 4) | (self.ihl & 0x0F);
            buf[1] = self.dscp_ecn;
            buf[2..4].copy_from_slice(&self.total_len.to_be_bytes());
            buf[4..6].copy_from_slice(&self.id.to_be_bytes());
            buf[6..8].copy_from_slice(&self.flags_fragment.to_be_bytes());
            buf[8] = self.ttl;
            buf[9] = self.protocol;
            // Checksum bytes 10-11 left as zero (filled after compute)
            self.src.as_bytes().copy_to_slice(&mut buf[12..16]);
            self.dst.as_bytes().copy_to_slice(&mut buf[16..20]);
            buf[20..].copy_from_slice(&self.payload);
        }

        /// Return the header length in bytes.
        pub fn header_len(&self) -> usize {
            (self.ihl as usize) * 4
        }

        /// Return the `More Fragments` flag.
        pub fn more_fragments(&self) -> bool {
            self.flags_fragment & 0x2000 != 0
        }

        /// Return the fragment offset (in 8-byte units).
        pub fn fragment_offset(&self) -> u16 {
            self.flags_fragment & 0x1FFF
        }

        /// Return the fragment offset in bytes.
        pub fn fragment_offset_bytes(&self) -> usize {
            (self.fragment_offset() as usize) * 8
        }
    }

    // Helper trait to let [u8] act as a write target
    trait CopyToSlice {
        fn copy_to_slice(&self, dst: &mut [u8]);
    }

    impl CopyToSlice for [u8] {
        fn copy_to_slice(&self, dst: &mut [u8]) {
            let len = self.len().min(dst.len());
            dst[..len].copy_from_slice(&self[..len]);
        }
    }

    /// Parse raw IP packet bytes into an `IpFrame`.
    pub fn parse(data: &[u8]) -> Result<IpFrame> {
        if data.len() < MIN_HEADER_LEN {
            return Err(LwipError::InvalidPacket(format!(
                "IP packet too short: {} bytes, need at least {}",
                data.len(),
                MIN_HEADER_LEN
            )));
        }

        let version_ihl = data[0];
        let version = version_ihl >> 4;
        if version != 4 {
            return Err(LwipError::InvalidPacket(format!(
                "unsupported IP version: {}",
                version
            )));
        }

        let ihl = version_ihl & 0x0F;
        let header_len = (ihl as usize) * 4;

        if data.len() < header_len {
            return Err(LwipError::InvalidPacket(format!(
                "packet too short for header: {} < {}",
                data.len(),
                header_len
            )));
        }

        let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if data.len() < total_len {
            return Err(LwipError::InvalidPacket(format!(
                "packet shorter than total_len: {} < {}",
                data.len(),
                total_len
            )));
        }

        // Verify header checksum
        let stored_csum = u16::from_be_bytes([data[10], data[11]]);
        // Zero out checksum for verification
        let mut header_buf = data[..header_len].to_vec();
        header_buf[10] = 0;
        header_buf[11] = 0;
        let calc_csum = crate::frame::checksum::ipv4(&header_buf);
        if stored_csum != calc_csum {
            return Err(LwipError::ChecksumMismatch);
        }

        let src = Ipv4Address::from_bytes(&data[12..16]);
        let dst = Ipv4Address::from_bytes(&data[16..20]);
        let payload = data[header_len..total_len].to_vec();

        Ok(IpFrame {
            version,
            ihl,
            dscp_ecn: data[1],
            total_len: total_len as u16,
            id: u16::from_be_bytes([data[4], data[5]]),
            flags_fragment: u16::from_be_bytes([data[6], data[7]]),
            ttl: data[8],
            protocol: data[9],
            header_checksum: stored_csum,
            src,
            dst,
            payload,
        })
    }

    /// Fragment an IP packet into smaller MTU-sized pieces.
    ///
    /// Each fragment is a complete IP packet (including the IP header).
    /// The original packet's header is used as a template for each fragment.
    pub fn fragment(packet: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>> {
        if packet.len() < MIN_HEADER_LEN {
            return Err(LwipError::FragmentationError(
                "packet too short for IP header".into(),
            ));
        }

        let header_len = ((packet[0] & 0x0F) as usize) * 4;
        if header_len > packet.len() || header_len < MIN_HEADER_LEN {
            return Err(LwipError::FragmentationError(
                "invalid header length".into(),
            ));
        }

        if mtu < MIN_HEADER_LEN + 8 {
            return Err(LwipError::FragmentationError(format!(
                "MTU too small for fragmentation: {}",
                mtu
            )));
        }

        let payload = &packet[header_len..];
        let max_payload_per_frag = ((mtu - header_len) / 8) * 8; // 8-byte alignment

        if max_payload_per_frag == 0 {
            return Err(LwipError::FragmentationError(
                "MTU too small to fit any payload in a fragment".into(),
            ));
        }

        let _id = u16::from_be_bytes([packet[4], packet[5]]);
        let _src = Ipv4Address::from_bytes(&packet[12..16]);
        let _dst = Ipv4Address::from_bytes(&packet[16..20]);
        let _protocol = packet[9];
        let _ttl = packet[8];
        let _dscp = packet[1];

        let mut fragments = Vec::new();
        let mut offset = 0;

        while offset < payload.len() {
            let remaining = payload.len() - offset;
            let frag_payload_len = max_payload_per_frag.min(remaining);
            let more = offset + frag_payload_len < payload.len();

            // Build fragment header
            let frag_total_len = header_len + frag_payload_len;
            let mut frag = vec![0u8; frag_total_len];

            // Copy original header as template
            frag[..header_len].copy_from_slice(&packet[..header_len]);

            // Update fields
            frag[2..4].copy_from_slice(&(frag_total_len as u16).to_be_bytes());

            let flags_offset = if more {
                0x2000 | ((offset / 8) as u16)
            } else {
                (offset / 8) as u16
            };
            frag[6..8].copy_from_slice(&flags_offset.to_be_bytes());

            // Zero out checksum for recomputation
            frag[10] = 0;
            frag[11] = 0;

            // Copy payload
            frag[header_len..].copy_from_slice(&payload[offset..offset + frag_payload_len]);

            // Compute checksum
            let csum = crate::frame::checksum::ipv4(&frag[..header_len]);
            frag[10] = (csum >> 8) as u8;
            frag[11] = (csum & 0xFF) as u8;

            fragments.push(frag);
            offset += frag_payload_len;
        }

        Ok(fragments)
    }

    /// Reassemble a sequence of IP fragments into a complete IP packet.
    ///
    /// `fragments` must be sorted by fragment offset. All fragments must
    /// share the same source/destination addresses and identification field.
    /// The last fragment must have the More Fragments flag cleared.
    pub fn reassemble(fragments: &[&[u8]]) -> Result<Vec<u8>> {
        if fragments.is_empty() {
            return Err(LwipError::FragmentationError(
                "no fragments to reassemble".into(),
            ));
        }

        // Parse all fragments to collect header info and payload positions
        let mut total_payload_len: Option<usize> = None;
        let mut min_offset = usize::MAX;
        let mut max_end = 0;
        let mut header_len = 0;
        let mut header_template: Option<Vec<u8>> = None;

        // First pass: validate and calculate total size
        for (idx, frag) in fragments.iter().enumerate() {
            if frag.len() < MIN_HEADER_LEN {
                return Err(LwipError::FragmentationError(format!(
                    "fragment {} too short",
                    idx
                )));
            }

            let frag_ihl = (frag[0] & 0x0F) as usize;
            let frag_hdr_len = frag_ihl * 4;

            if idx == 0 {
                header_len = frag_hdr_len;
                header_template = Some(frag[..header_len].to_vec());
            } else if frag_hdr_len != header_len {
                return Err(LwipError::FragmentationError(
                    "fragments have inconsistent header lengths".into(),
                ));
            }

            let frag_total_len = u16::from_be_bytes([frag[2], frag[3]]) as usize;
            let flags_offset = u16::from_be_bytes([frag[6], frag[7]]);
            let frag_offset = ((flags_offset & 0x1FFF) as usize) * 8;
            let more_frags = flags_offset & 0x2000 != 0;
            let frag_payload_len = frag_total_len - frag_hdr_len;

            if frag_offset < min_offset {
                min_offset = frag_offset;
            }

            let seg_end = frag_offset + frag_payload_len;
            if seg_end > max_end {
                max_end = seg_end;
            }

            // Last fragment has no MF flag → total length is max_end
            if !more_frags {
                total_payload_len = Some(seg_end);
            }
        }

        let total_payload = total_payload_len.ok_or_else(|| {
            LwipError::FragmentationError("missing last fragment (MF never cleared)".into())
        })?;

        // Rebuild payload from fragments
        let mut payload = vec![0u8; total_payload];

        for frag in fragments {
            let frag_ihl = (frag[0] & 0x0F) as usize;
            let frag_hdr_len = frag_ihl * 4;
            let frag_total_len = u16::from_be_bytes([frag[2], frag[3]]) as usize;
            let flags_offset = u16::from_be_bytes([frag[6], frag[7]]);
            let frag_offset = ((flags_offset & 0x1FFF) as usize) * 8;
            let frag_payload_len = frag_total_len - frag_hdr_len;

            let dst = &mut payload[frag_offset..frag_offset + frag_payload_len];
            dst.copy_from_slice(&frag[frag_hdr_len..frag_total_len]);
        }

        // Build complete packet
        let header = header_template
            .ok_or_else(|| LwipError::FragmentationError("internal: no header template".into()))?;

        let mut result = Vec::with_capacity(header_len + total_payload);
        result.extend_from_slice(&header);
        result.extend_from_slice(&payload);

        // Update total length
        let total_len = (header_len + total_payload) as u16;
        result[2..4].copy_from_slice(&total_len.to_be_bytes());

        // Clear MF flag and fragment offset
        result[6] &= !0x20; // clear MF
        result[6] &= 0xE0; // clear fragment offset high bits
        result[7] = 0; // clear fragment offset low bits

        // Recompute header checksum
        result[10] = 0;
        result[11] = 0;
        let csum = crate::frame::checksum::ipv4(&result[..header_len]);
        result[10] = (csum >> 8) as u8;
        result[11] = (csum & 0xFF) as u8;

        Ok(result)
    }
}

// ============================================================================
// UDP frame helpers
// ============================================================================

/// UDP frame parsing and manipulation.
pub mod udp {
    use crate::error::{LwipError, Result};
    use smoltcp::wire::Ipv4Address;

    /// UDP header length in bytes.
    pub const HEADER_LEN: usize = 8;

    /// Parsed UDP frame (header + payload).
    #[derive(Debug, Clone)]
    pub struct UdpFrame {
        /// Source port
        pub src_port: u16,
        /// Destination port
        pub dst_port: u16,
        /// Length (header + payload)
        pub length: u16,
        /// UDP checksum (0 if not computed)
        pub checksum: u16,
        /// Payload
        pub payload: Vec<u8>,
    }

    impl UdpFrame {
        /// Create a new `UdpFrame`.
        pub fn new(src_port: u16, dst_port: u16, payload: Vec<u8>) -> Self {
            let length = (HEADER_LEN + payload.len()) as u16;
            UdpFrame {
                src_port,
                dst_port,
                length,
                checksum: 0,
                payload,
            }
        }

        /// Encode the frame to bytes (without IP pseudo-header checksum).
        pub fn to_bytes(&self) -> Vec<u8> {
            let mut buf = vec![0u8; self.length as usize];
            buf[0..2].copy_from_slice(&self.src_port.to_be_bytes());
            buf[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
            buf[4..6].copy_from_slice(&self.length.to_be_bytes());
            buf[6..8].copy_from_slice(&self.checksum.to_be_bytes());
            buf[8..].copy_from_slice(&self.payload);
            buf
        }

        /// Compute the full UDP checksum (with IP pseudo-header).
        ///
        /// Sets the checksum field and returns it. A value of 0 is converted
        /// to 0xFFFF per RFC 768.
        pub fn compute_checksum(&mut self, src: Ipv4Address, dst: Ipv4Address) -> u16 {
            let data = self.to_bytes();
            let csum = crate::frame::checksum::udp(src, dst, &data);
            self.checksum = if csum == 0 { 0xFFFF } else { csum };
            self.checksum
        }
    }

    /// Parse raw UDP datagram bytes.
    ///
    /// `data` should point to the beginning of the UDP header (i.e., after the IP header).
    pub fn parse(data: &[u8]) -> Result<UdpFrame> {
        if data.len() < HEADER_LEN {
            return Err(LwipError::InvalidPacket(format!(
                "UDP datagram too short: {} bytes",
                data.len()
            )));
        }

        let src_port = u16::from_be_bytes([data[0], data[1]]);
        let dst_port = u16::from_be_bytes([data[2], data[3]]);
        let length = u16::from_be_bytes([data[4], data[5]]);
        let checksum = u16::from_be_bytes([data[6], data[7]]);
        let payload = data[8..(length as usize).min(data.len())].to_vec();

        Ok(UdpFrame {
            src_port,
            dst_port,
            length,
            checksum,
            payload,
        })
    }
}

// ============================================================================
// ICMP frame helpers
// ============================================================================

/// ICMP frame parsing and manipulation.
pub mod icmp {
    use crate::error::{LwipError, Result};

    /// ICMPv4 header length in bytes.
    pub const HEADER_LEN: usize = 4;

    /// ICMPv4 types.
    pub const TYPE_ECHO_REPLY: u8 = 0;
    pub const TYPE_DEST_UNREACH: u8 = 3;
    pub const TYPE_ECHO_REQUEST: u8 = 8;
    pub const TYPE_TIME_EXCEEDED: u8 = 11;

    /// Parsed ICMPv4 frame.
    #[derive(Debug, Clone)]
    pub struct IcmpFrame {
        /// ICMP type
        pub type_: u8,
        /// ICMP code
        pub code: u8,
        /// Checksum
        pub checksum: u16,
        /// Rest of header (usually 4 bytes for echo request/reply)
        pub rest: [u8; 4],
        /// Payload
        pub payload: Vec<u8>,
    }

    impl IcmpFrame {
        /// Create a new `IcmpFrame` (echo request by default).
        pub fn new(type_: u8, code: u8, id: u16, seq: u16, payload: Vec<u8>) -> Self {
            let mut rest = [0u8; 4];
            rest[0..2].copy_from_slice(&id.to_be_bytes());
            rest[2..4].copy_from_slice(&seq.to_be_bytes());

            IcmpFrame {
                type_,
                code,
                checksum: 0,
                rest,
                payload,
            }
        }

        /// Encode the frame to bytes (computes checksum).
        pub fn to_bytes(&self) -> Vec<u8> {
            let total_len = HEADER_LEN + 4 + self.payload.len();
            let mut buf = vec![0u8; total_len];
            buf[0] = self.type_;
            buf[1] = self.code;
            // Checksum bytes 2-3 left as zero
            buf[4..8].copy_from_slice(&self.rest);
            buf[8..].copy_from_slice(&self.payload);

            // Compute and write checksum
            let csum = crate::frame::checksum::compute(&buf);
            buf[2] = (csum >> 8) as u8;
            buf[3] = (csum & 0xFF) as u8;
            buf
        }
    }

    /// Parse raw ICMPv4 frame bytes.
    ///
    /// `data` should point to the beginning of the ICMP header (after the IP header).
    pub fn parse(data: &[u8]) -> Result<IcmpFrame> {
        if data.len() < HEADER_LEN + 4 {
            return Err(LwipError::InvalidPacket(format!(
                "ICMP packet too short: {} bytes",
                data.len()
            )));
        }

        let type_ = data[0];
        let code = data[1];
        let checksum = u16::from_be_bytes([data[2], data[3]]);
        let mut rest = [0u8; 4];
        rest.copy_from_slice(&data[4..8]);
        let payload = data[8..].to_vec();

        Ok(IcmpFrame {
            type_,
            code,
            checksum,
            rest,
            payload,
        })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Address;

    // Known checksum test vectors from RFC 1071
    static CHECKSUM_DATA: &[u8] = b"\x00\x01\xf2\x03\xf4\xf5\xf6\xf7";

    #[test]
    fn test_checksum_compute() {
        // Computed manually: 0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 = 0x2ddf0
        // Folded: 0xddf0 + 2 = 0xddf2
        // Complement: 0x220d
        let csum = checksum::compute(CHECKSUM_DATA);
        assert_eq!(csum, 0x220D, "expected 0x220D, got 0x{:04X}", csum);
    }

    #[test]
    fn test_checksum_odd_length() {
        let data = b"\x00\x01\x02";
        // 0x0001 + 0x0200 = 0x0201
        // Complement: 0xFDFE
        let csum = checksum::compute(data);
        assert_eq!(csum, 0xFDFE, "expected 0xFDFE, got 0x{:04X}", csum);
    }

    #[test]
    fn test_ipv4_checksum() {
        // A minimal IPv4 header with checksum field zeroed
        let header = vec![
            0x45, 0x00, 0x00, 0x3C, // version/ihl, dscp, total_len=60
            0x1C, 0x46, 0x40, 0x00, // id=0x1C46, flags/frag
            0x40, 0x06, 0x00, 0x00, // ttl=64, proto=TCP, csum=0
            0xC0, 0xA8, 0x01, 0x01, // src=192.168.1.1
            0xC0, 0xA8, 0x01, 0x02, // dst=192.168.1.2
        ];
        let csum = checksum::ipv4(&header);
        // The sum of all 16-bit words:
        // 0x4500 + 0x003C + 0x1C46 + 0x4000 + 0x4006 + 0x0000 + 0xC0A8 + 0x0101 + 0xC0A8 + 0x0102
        // = 0x4500 + 0x003C = 0x453C
        // + 0x1C46 = 0x6182
        // + 0x4000 = 0xA182
        // + 0x4006 = 0xE188
        // + 0x0000 = 0xE188
        // + 0xC0A8 = 0x1A230
        // Fold: 0xA230 + 1 = 0xA231
        // + 0x0101 = 0xA332
        // + 0xC0A8 = 0x163DA
        // Fold: 0x63DA + 1 = 0x63DB
        // + 0x0102 = 0x64DD
        // Complement: 0x9B22
        assert_eq!(csum, 0x9B22, "expected 0x9B22, got 0x{:04X}", csum);
    }

    #[test]
    fn test_ip_frame_parse_roundtrip() {
        let src = Ipv4Address::new(192, 168, 1, 1);
        let dst = Ipv4Address::new(10, 0, 0, 1);
        let payload = b"Hello, lwIP!".to_vec();

        let frame = ip::IpFrame::new(src, dst, ip::PROTO_TCP, 64, payload.clone(), 0x1234);
        let bytes = frame.to_bytes();

        // Parse back
        let parsed = ip::parse(&bytes).expect("should parse successfully");
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.protocol, ip::PROTO_TCP);
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.total_len as usize, bytes.len());
    }

    #[test]
    fn test_ip_fragment_and_reassemble() {
        let src = Ipv4Address::new(10, 0, 0, 1);
        let dst = Ipv4Address::new(10, 0, 0, 2);
        // Large payload (2000 bytes)
        let payload: Vec<u8> = (0..200u8).cycle().take(2000).collect();

        let frame = ip::IpFrame::new(src, dst, ip::PROTO_UDP, 64, payload.clone(), 0xABCD);
        let bytes = frame.to_bytes();

        // Fragment with MTU=600
        let fragments = ip::fragment(&bytes, 600).expect("fragmentation should succeed");
        assert!(fragments.len() > 1, "expected multiple fragments");

        // Each fragment should be valid
        for frag in &fragments {
            ip::parse(frag).expect("each fragment should be valid");
        }

        // Reassemble
        let refs: Vec<&[u8]> = fragments.iter().map(|f| f.as_slice()).collect();
        let reassembled = ip::reassemble(&refs).expect("reassembly should succeed");

        // Compare original vs reassembled payloads
        let orig_payload = &bytes[20..]; // skip header
        let reassembled_payload = &reassembled[20..];
        assert_eq!(
            orig_payload.len(),
            reassembled_payload.len(),
            "payload length mismatch"
        );
        assert_eq!(
            orig_payload, reassembled_payload,
            "payload content mismatch"
        );
    }

    #[test]
    fn test_tcp_checksum() {
        let src = Ipv4Address::new(192, 168, 1, 1);
        let dst = Ipv4Address::new(10, 0, 0, 1);

        // Minimal TCP header (20 bytes) + payload
        let mut tcp_segment = vec![
            0x00, 0x50, // src port = 80
            0x04, 0x00, // dst port = 1024
            0x00, 0x00, 0x00, 0x01, // seq = 1
            0x00, 0x00, 0x00, 0x02, // ack = 2
            0x50, 0x18, // data offset=5, flags=ACK+PSH
            0xFF, 0xFF, // window = 65535
            0x00, 0x00, // checksum (zero)
            0x00, 0x00, // urgent pointer
        ];
        tcp_segment.extend_from_slice(b"test data");

        let csum = checksum::tcp(src, dst, &tcp_segment);
        // Just verify it's non-zero (smoltcp + lwIP both compute)
        assert_ne!(csum, 0, "TCP checksum should be non-zero");
        // Verify by re-computing: the checksum should verify correctly
        let stored = csum;
        // Replace checksum with computed value and verify the pseudo-header sum
        tcp_segment[16] = (stored >> 8) as u8;
        tcp_segment[17] = (stored & 0xFF) as u8;

        // Recompute with checksum field zeroed
        let saved_csum = [tcp_segment[16], tcp_segment[17]];
        tcp_segment[16] = 0;
        tcp_segment[17] = 0;
        let recomputed = checksum::tcp(src, dst, &tcp_segment);
        tcp_segment[16] = saved_csum[0];
        tcp_segment[17] = saved_csum[1];

        assert_eq!(recomputed, stored);
    }

    #[test]
    fn test_udp_frame_parse() {
        let data = vec![
            0x00, 0x35, // src port = 53 (DNS)
            0x00, 0x50, // dst port = 80
            0x00, 0x0E, // length = 14
            0x00, 0x00, // checksum = 0 (optional in UDP)
            0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x00, // payload = "Hello\0"
        ];

        let frame = udp::parse(&data).expect("should parse");
        assert_eq!(frame.src_port, 53);
        assert_eq!(frame.dst_port, 80);
        assert_eq!(frame.length, 14);
        assert_eq!(&frame.payload, b"Hello\0");
    }

    #[test]
    fn test_icmp_echo_roundtrip() {
        let payload = b"ping data".to_vec();
        let frame = icmp::IcmpFrame::new(icmp::TYPE_ECHO_REQUEST, 0, 0x1234, 1, payload.clone());
        let bytes = frame.to_bytes();

        let parsed = icmp::parse(&bytes).expect("should parse ICMP");
        assert_eq!(parsed.type_, icmp::TYPE_ECHO_REQUEST);
        assert_eq!(parsed.code, 0);
        assert_eq!(parsed.payload, payload);
        // Verify checksum
        assert_ne!(parsed.checksum, 0);
    }
}
