use std::time::Instant;

// ─── Int128 ─────────────────────────────────────────────────────────────────

/// A simple 128-bit integer, used for connection IDs / session keys where the
/// openppp2 C++ code uses `__int128` or a pair of `uint64_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Int128(pub u64, pub u64);

impl Int128 {
    pub const ZERO: Self = Self(0, 0);

    pub fn new(hi: u64, lo: u64) -> Self {
        Self(hi, lo)
    }

    /// Convert to big-endian bytes.
    pub fn to_be_bytes(self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&self.0.to_be_bytes());
        buf[8..].copy_from_slice(&self.1.to_be_bytes());
        buf
    }

    /// Convert from big-endian bytes.
    pub fn from_be_bytes(bytes: &[u8; 16]) -> Self {
        let hi = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        let lo = u64::from_be_bytes(bytes[8..].try_into().unwrap());
        Self(hi, lo)
    }

    /// XOR with another Int128.
    pub fn xor(self, other: Self) -> Self {
        Self(self.0 ^ other.0, self.1 ^ other.1)
    }
}

impl From<(u64, u64)> for Int128 {
    fn from(val: (u64, u64)) -> Self {
        Self(val.0, val.1)
    }
}

// ─── Buffer ─────────────────────────────────────────────────────────────────

/// A simple heap-allocated buffer, similar to lwIP's `pbuf` but simplified.
#[derive(Debug, Clone)]
pub struct Buffer {
    data: Box<[u8]>,
}

impl Buffer {
    /// Allocate a zeroed buffer of `size` bytes.
    pub fn new(size: usize) -> Self {
        let data = vec![0u8; size].into_boxed_slice();
        Self { data }
    }

    /// Allocate from an existing byte slice.
    pub fn from_slice(data: &[u8]) -> Self {
        Self {
            data: data.to_vec().into_boxed_slice(),
        }
    }

    /// Allocate from a `Vec<u8>`.
    pub fn from_vec(data: Vec<u8>) -> Self {
        Self {
            data: data.into_boxed_slice(),
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Resize the buffer, preserving existing data.
    pub fn resize(&mut self, new_len: usize) {
        let mut v = self.data.to_vec();
        v.resize(new_len, 0);
        self.data = v.into_boxed_slice();
    }
}

impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

// ─── Stopwatch ──────────────────────────────────────────────────────────────

/// A simple performance timer, similar to the C++ `Stopwatch` class.
#[derive(Debug, Clone)]
pub struct Stopwatch {
    start: Instant,
}

impl Stopwatch {
    /// Create a new stopwatch and start it.
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    /// Reset the stopwatch to the current time.
    pub fn reset(&mut self) {
        self.start = Instant::now();
    }

    /// Get elapsed time in milliseconds since creation/last reset.
    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Get elapsed time in microseconds.
    pub fn elapsed_us(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }

    /// Get elapsed time as a `std::time::Duration`.
    pub fn elapsed(&self) -> std::time::Duration {
        self.start.elapsed()
    }

    /// Check if more than `ms` milliseconds have elapsed.
    pub fn is_expired_ms(&self, ms: u64) -> bool {
        self.elapsed_ms() >= ms
    }
}

impl Default for Stopwatch {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Network byte order helpers ─────────────────────────────────────────────

/// Network-to-host short (u16).
pub fn ntohs(val: u16) -> u16 {
    u16::from_be(val)
}

/// Host-to-network short (u16).
pub fn htons(val: u16) -> u16 {
    u16::to_be(val)
}

/// Network-to-host long (u32).
pub fn ntohl(val: u32) -> u32 {
    u32::from_be(val)
}

/// Host-to-network long (u32).
pub fn htonl(val: u32) -> u32 {
    u32::to_be(val)
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_int128() {
        let a = Int128::new(0x1234, 0x5678);
        let bytes = a.to_be_bytes();
        let b = Int128::from_be_bytes(&bytes);
        assert_eq!(a, b);
    }

    #[test]
    fn test_int128_xor() {
        let a = Int128::new(0xFF00, 0x00FF);
        let b = Int128::new(0x0FF0, 0xF00F);
        let c = a.xor(b);
        assert_eq!(c.0, 0xFF00 ^ 0x0FF0);
        assert_eq!(c.1, 0x00FF ^ 0xF00F);
    }

    #[test]
    fn test_buffer() {
        let mut buf = Buffer::new(64);
        assert_eq!(buf.len(), 64);
        assert!(!buf.is_empty());

        buf.as_mut_slice()[0] = 42;
        assert_eq!(buf.as_slice()[0], 42);

        let buf2 = Buffer::from_slice(&[1, 2, 3, 4]);
        assert_eq!(buf2.len(), 4);

        let mut buf3 = Buffer::from_vec(vec![5, 6, 7]);
        buf3.resize(10);
        assert_eq!(buf3.len(), 10);
        assert_eq!(buf3.as_slice()[0], 5);
    }

    #[test]
    fn test_stopwatch() {
        let sw = Stopwatch::new();
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(sw.elapsed_ms() >= 10);
        assert!(sw.elapsed_us() >= 10_000);
        assert!(sw.is_expired_ms(1)); // after 10ms sleep, should be expired at 1ms
    }

    #[test]
    fn test_byte_order() {
        assert_eq!(htons(0x1234), 0x1234u16.to_be());
        assert_eq!(ntohs(0x1234), 0x1234u16.to_be());
        assert_eq!(htonl(0x12345678), 0x12345678u32.to_be());
        assert_eq!(ntohl(0x12345678), 0x12345678u32.to_be());
    }
}
