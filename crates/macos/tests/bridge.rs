// The standalone bridge is imported as a private test module. Its executable-only
// entry points are intentionally unused in this compilation mode; keep the
// implementation itself unchanged and scope the lint exception to this include.
#[allow(dead_code)]
#[path = "../../../tools/climax/m11/opaque_bridge.rs"]
mod opaque_bridge;

#[test]
fn m11_rust_transport_fixture_stays_opaque_and_bounded() {
    let mut frame = Vec::new();
    frame.extend_from_slice(opaque_bridge::MAGIC);
    frame.extend_from_slice(&5u32.to_be_bytes());
    frame.extend_from_slice(&4u32.to_be_bytes());
    frame.extend_from_slice(b"\0req\xff");
    frame.extend_from_slice(b"auth");
    assert_eq!(opaque_bridge::transform(&frame).unwrap(), frame);

    let mut oversized = Vec::new();
    oversized.extend_from_slice(opaque_bridge::MAGIC);
    oversized.extend_from_slice(&((opaque_bridge::MAX_OPAQUE_BYTES + 1) as u32).to_be_bytes());
    oversized.extend_from_slice(&0u32.to_be_bytes());
    oversized.resize(16 + opaque_bridge::MAX_OPAQUE_BYTES + 1, 0);
    assert_eq!(
        opaque_bridge::transform(&oversized).unwrap_err(),
        "m11_bridge_bounds"
    );
}
