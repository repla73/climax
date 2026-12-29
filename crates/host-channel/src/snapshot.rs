//! Resource budget for complete messages carried by chunked transports.
//! This is not a durable policy-size limit or a bound on decoded JSON memory.
use crate::{Result, require};

/// Maximum serialized envelope, including outer message tags and signatures.
/// Retained histories have no intrinsic total-size bound: messages above this
/// transport budget fail closed; they are never truncated or partially applied.
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

pub fn check_snapshot_size(bytes: usize) -> Result<()> {
    require(bytes <= MAX_SNAPSHOT_BYTES, "snapshot_too_large")
}

fn checked_len(current: usize, additional: usize) -> Result<usize> {
    let next = current.checked_add(additional).ok_or("snapshot_too_large")?;
    check_snapshot_size(next)?;
    Ok(next)
}

/// One bounded reassembly buffer shared by mTLS/WebSocket and local policy IPC.
/// Growth requests are geometric but capped, so small chunks do not cause a
/// realloc per byte and a final non-power-of-two chunk cannot double past the
/// budget. The allocator may have its own bookkeeping/rounding overhead.
#[derive(Default)]
pub struct SnapshotBuffer {
    bytes: Vec<u8>,
}
impl SnapshotBuffer {
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    fn reserve_chunk(&mut self, additional: usize) -> Result<usize> {
        // Reject before allocation, resize, or copying any untrusted bytes.
        let next = checked_len(self.bytes.len(), additional)?;
        if next > self.bytes.capacity() {
            let target = next.checked_next_power_of_two().ok_or("snapshot_too_large")?
                .min(MAX_SNAPSHOT_BYTES);
            self.bytes.try_reserve_exact(target - self.bytes.len())
                .map_err(|_| "backpressure")?;
        }
        Ok(next)
    }
    pub fn append(&mut self, chunk: &[u8]) -> Result<()> {
        self.reserve_chunk(chunk.len())?;
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }
    /// Reserve the next local-IPC payload before reading it from the socket.
    pub fn next_chunk(&mut self, size: usize) -> Result<&mut [u8]> {
        let next = self.reserve_chunk(size)?;
        let start = self.bytes.len();
        self.bytes.resize(next, 0);
        Ok(&mut self.bytes[start..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_length_boundary_and_integer_overflow_are_checked() {
        assert_eq!(checked_len(0, MAX_SNAPSHOT_BYTES), Ok(MAX_SNAPSHOT_BYTES));
        assert_eq!(checked_len(MAX_SNAPSHOT_BYTES - 1, 1), Ok(MAX_SNAPSHOT_BYTES));
        assert_eq!(checked_len(MAX_SNAPSHOT_BYTES, 1), Err("snapshot_too_large"));
        assert_eq!(checked_len(1, usize::MAX), Err("snapshot_too_large"));
        assert_eq!(checked_len(usize::MAX, 1), Err("snapshot_too_large"));
    }

    #[test]
    fn rejected_chunks_leave_allocation_and_accumulated_bytes_unchanged() {
        let mut buffer = SnapshotBuffer::default();
        buffer.next_chunk(MAX_SNAPSHOT_BYTES).unwrap().fill(b'x');
        let pointer = buffer.bytes.as_ptr();
        let capacity = buffer.bytes.capacity();
        assert!(capacity <= MAX_SNAPSHOT_BYTES);
        assert_eq!(buffer.append(b"!"), Err("snapshot_too_large"));
        assert_eq!(buffer.next_chunk(usize::MAX).err(), Some("snapshot_too_large"));
        assert_eq!(buffer.bytes.len(), MAX_SNAPSHOT_BYTES);
        assert_eq!(buffer.bytes.capacity(), capacity);
        assert_eq!(buffer.bytes.as_ptr(), pointer);
        assert!(buffer.as_slice().iter().all(|byte| *byte == b'x'));
        let mut empty = SnapshotBuffer::default();
        assert_eq!(empty.next_chunk(MAX_SNAPSHOT_BYTES + 1).err(), Some("snapshot_too_large"));
        assert_eq!(empty.bytes.capacity(), 0);
        assert!(empty.is_empty());
    }

    #[test]
    fn tiny_chunks_grow_geometrically_without_exceeding_the_wire_budget() {
        let mut buffer = SnapshotBuffer::default();
        let mut growths = 0;
        let mut capacity = 0;
        for _ in 0..4097 {
            buffer.append(b"x").unwrap();
            if buffer.bytes.capacity() != capacity {
                growths += 1;
                capacity = buffer.bytes.capacity();
            }
            assert!(capacity <= MAX_SNAPSHOT_BYTES);
        }
        assert!(growths <= 14, "tiny chunks must not reserve once per append");
        buffer.next_chunk(MAX_SNAPSHOT_BYTES - buffer.bytes.len()).unwrap();
        assert_eq!(buffer.bytes.len(), MAX_SNAPSHOT_BYTES);
        assert!(buffer.bytes.capacity() <= MAX_SNAPSHOT_BYTES);
    }
}
