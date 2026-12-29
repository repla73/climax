use std::io::{Read, Write};

pub const MAGIC: &[u8; 8] = b"CLMXM11\0";
pub const MAX_OPAQUE_BYTES: usize = 131_072;
pub const HEADER_BYTES: usize = 16;
pub const MAX_FRAME_BYTES: usize = HEADER_BYTES + MAX_OPAQUE_BYTES * 2;

pub type Result<T> = std::result::Result<T, String>;

fn length(raw: &[u8]) -> usize {
    u32::from_be_bytes(raw.try_into().expect("four-byte length")) as usize
}

pub fn transform(frame: &[u8]) -> Result<Vec<u8>> {
    if frame.len() < HEADER_BYTES || frame.len() > MAX_FRAME_BYTES {
        return Err("m11_bridge_bounds".into());
    }
    if &frame[..MAGIC.len()] != MAGIC {
        return Err("m11_bridge_magic".into());
    }
    let request_len = length(&frame[8..12]);
    let authorization_len = length(&frame[12..16]);
    if request_len > MAX_OPAQUE_BYTES || authorization_len > MAX_OPAQUE_BYTES {
        return Err("m11_bridge_bounds".into());
    }
    let expected = HEADER_BYTES
        .checked_add(request_len)
        .and_then(|value| value.checked_add(authorization_len))
        .ok_or_else(|| "m11_bridge_bounds".to_string())?;
    if expected != frame.len() {
        return Err("m11_bridge_length".into());
    }
    // Deliberately opaque. This fixture does not parse JSON, mint authority,
    // consume T1, or own T2. Exact bytes are returned only so qualification can
    // prove the Swift entrance handed the original request and authorization to Rust.
    Ok(frame.to_vec())
}

pub fn run<R: Read, W: Write>(reader: R, mut writer: W) -> Result<()> {
    let mut frame = Vec::with_capacity(MAX_FRAME_BYTES);
    reader
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut frame)
        .map_err(|error| format!("m11_bridge_read:{error}"))?;
    let output = transform(&frame)?;
    writer
        .write_all(&output)
        .map_err(|error| format!("m11_bridge_write:{error}"))?;
    writer
        .flush()
        .map_err(|error| format!("m11_bridge_flush:{error}"))
}

fn main() {
    if let Err(error) = run(std::io::stdin().lock(), std::io::stdout().lock()) {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(request: &[u8], authorization: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&(request.len() as u32).to_be_bytes());
        raw.extend_from_slice(&(authorization.len() as u32).to_be_bytes());
        raw.extend_from_slice(request);
        raw.extend_from_slice(authorization);
        raw
    }

    #[test]
    fn opaque_bytes_round_trip_exactly() {
        let request = b"{not-json}\0\xff";
        let authorization = b"\x00opaque-authorization\xff";
        let raw = frame(request, authorization);
        assert_eq!(transform(&raw).unwrap(), raw);
    }

    #[test]
    fn bounds_lengths_magic_and_trailing_bytes_fail_closed() {
        let mut wrong_magic = frame(b"a", b"b");
        wrong_magic[0] ^= 1;
        assert_eq!(transform(&wrong_magic).unwrap_err(), "m11_bridge_magic");

        let mut wrong_length = frame(b"a", b"b");
        wrong_length[11] = 9;
        assert_eq!(transform(&wrong_length).unwrap_err(), "m11_bridge_length");

        let mut trailing = frame(b"a", b"b");
        trailing.push(0);
        assert_eq!(transform(&trailing).unwrap_err(), "m11_bridge_length");

        let too_large = vec![0u8; MAX_FRAME_BYTES + 1];
        assert_eq!(transform(&too_large).unwrap_err(), "m11_bridge_bounds");
    }
}
