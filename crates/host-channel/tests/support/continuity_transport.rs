//! Real v3 TLS/WebSocket framing only; no policy, receipt or execution authority.
use super::*;
use crate::{continuity::{Message as V3, Query}, idle::{PolicyHead, Probe}, test_support::Certificates};
use serde_json::json;
use tokio::io::AsyncWriteExt;

type TestChannel = Channel<tokio::io::DuplexStream>;

async fn pair(certificates: &Certificates) -> (TestChannel, TestChannel) {
    let (a,b) = tokio::io::duplex(4096);
    let server_pin = hash(certificates.server.as_ref());
    let host_pin = hash(certificates.host.as_ref());
    let name = certificates.authority_server_name();
    let (host,server) = tokio::join!(
        Channel::connect_host_v3(a,certificates.host_credentials(),&name,&server_pin),
        Channel::accept_host_versioned(b,certificates.server_credentials(),&host_pin));
    let (host,server) = (host.expect("fixture: actual v3 client handshake"),server.expect("fixture: actual v3 server handshake"));
    assert_eq!(host.protocol_version(),3);assert_eq!(server.protocol_version(),3);
    assert_eq!(host.peer().binding(),server.peer().binding());
    (host,server)
}

fn valid_message(channel: &TestChannel) -> V3 {
    let head = PolicyHead { authority_id:"authority".into(),authority_generation:1,control_revision:1,
        target:json!({"host_ref":"host","host_generation":"1","broker_ref":"broker","broker_generation":"1"}),
        update_digest:hash(b"continuity transport fixture head") };
    let nonce = Probe::new(head.clone()).unwrap().nonce;
    let query = Query { schema:"climax.retained-session-query/1".into(),head,nonce,broker_revision:1,
        deadline_ms:channel.session_expiry_ms().unwrap(),actors:vec![] };
    query.validate().expect("positive control: closed query is schema-valid");
    V3::Resolve(query)
}

async fn valid_roundtrip(host: &mut TestChannel,server: &mut TestChannel,message: &V3) {
    let (sent,received) = tokio::join!(host.send_continuity(message),server.receive_continuity());
    sent.expect("positive control: real v3 sender");
    assert_eq!(&received.expect("positive control: real v3 frame decode"),message);
    host.check_session_identity().unwrap();server.check_session_identity().unwrap();
}

async fn raw_frames(sender: &mut TestChannel,frames: Vec<Vec<u8>>) -> crate::Result<()> {
    // The hostile sender uses the component's existing deadline, as do existing
    // raw snapshot fixtures. No new total timeout or receiver deadline override.
    tokio::time::timeout(DEADLINE,async {
        for frame in frames {
            sender.ws.send(WsMessage::Binary(frame.into())).await.map_err(|_|"disconnected")?;
        }
        Ok(())
    }).await.map_err(|_|"timeout")?
}

async fn poisoned(receiver: &mut TestChannel,valid: &V3) {
    assert!(!receiver.usable,"failed input permanently poisons this session");
    assert_eq!(receiver.check_session_identity(),Err("disconnected"));
    // Frozen v3 combines wrong-version and unusable checks in this error. Do
    // not relabel it as the v2 API's disconnected result or accept a message.
    assert_eq!(receiver.receive_continuity().await.err(),Some("unsupported_version"));
    assert_eq!(receiver.send_continuity(valid).await,Err("unsupported_version"));
    assert!(!receiver.usable);
}

#[tokio::test]
async fn v3_oversized_kind_and_cumulative_body_reject_before_decode_or_terminator() {
    let certificates = Certificates::new();
    for kind_header in [true,false] {
        let (mut host,mut server) = pair(&certificates).await;
        let valid = valid_message(&host);
        valid_roundtrip(&mut host,&mut server,&valid).await;
        let frames = if kind_header {
            // Structurally valid JSON and a legal small WebSocket frame, but
            // 65 bytes exceeds the kind-header cap before kind validation.
            let bytes = encode(&"r".repeat(63)).unwrap();assert_eq!(bytes.len(),65);
            vec![bytes]
        } else {
            assert_eq!(MAX_MESSAGE,262_144);
            // Both body frames are legal individually. Their sum is exactly
            // the non-application budget plus one. Deliberately no terminator:
            // rejection must precede JSON decode or waiting for another frame.
            vec![encode(&valid.kind()).unwrap(),vec![b'x';MAX_MESSAGE],vec![b'x']]
        };
        let (sent,received) = tokio::join!(raw_frames(&mut host,frames),server.receive_continuity());
        sent.expect("fixture: complete hostile frames traversed actual TLS");
        assert_eq!(received,Err("backpressure"),"header overflow={kind_header}");
        poisoned(&mut server,&valid).await;
    }
}

#[tokio::test]
async fn v3_truncated_json_and_partial_websocket_frame_never_return_a_message() {
    let certificates = Certificates::new();
    for raw_partial_frame in [false,true] {
        let (mut host,mut server) = pair(&certificates).await;
        let valid = valid_message(&host);
        valid_roundtrip(&mut host,&mut server,&valid).await;
        if raw_partial_frame {
            host.ws.send(WsMessage::Binary(encode(&valid.kind()).unwrap().into())).await.unwrap();
            // A valid prefix of a masked binary WebSocket frame header,
            // written through the established TLS stream, not a fake receive.
            // The peer stays open; no complete next WebSocket frame exists.
            host.ws.get_mut().write_all(&[0x82,0xff,0x00]).await.unwrap();
            host.ws.get_mut().flush().await.unwrap();
            assert_eq!(DEADLINE,Duration::from_secs(5));
            assert_eq!(server.receive_continuity().await,Err("timeout"),
                "only the unchanged component receive deadline ends a held-open partial frame");
            assert_eq!(host.protocol_version(),3,"retain the open peer through the receive deadline");
        } else {
            let value = serde_json::to_value(&valid).unwrap();
            let mut bytes = climax_contracts::authorization::snapshot_bytes(&value).unwrap();
            assert_eq!(bytes.pop(),Some(b'}'),"truncate one actual closing JSON byte");
            let frames = vec![encode(&valid.kind()).unwrap(),bytes,vec![]];
            let (sent,received) = tokio::join!(raw_frames(&mut host,frames),server.receive_continuity());
            sent.expect("fixture: explicitly terminated truncated body reached the real decoder");
            assert_eq!(received,Err("schema_invalid"));
        }
        poisoned(&mut server,&valid).await;
    }
}
