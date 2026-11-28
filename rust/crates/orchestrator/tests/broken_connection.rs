//! A module that disappears in the middle of a frame, or a peer that goes
//! away while the host is still writing, must fail the connection instead of
//! hanging the supervisor.

use std::time::Duration;

use avscan_manifest::{parse_manifest, Manifest, HOST_API_VERSION};
use avscan_orchestrator::bus::new_bus;
use avscan_orchestrator::session::{Connection, HostError, Session, SessionEnd, Timeouts};
use avscan_protocol::{encode_frame, FrameReader, Message};
use serde_json::{json, Map, Value};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};

const WAIT: Duration = Duration::from_secs(5);
const MODULE_ID: &str = "ghost_mod";

fn manifest() -> Manifest {
    let value = json!({
        "id": MODULE_ID,
        "name": "Ghost",
        "version": "0.1.0",
        "api_version": 1,
        "entry": { "exe": "ghost" },
    });
    let text = value.to_string();
    parse_manifest(&text, HOST_API_VERSION).unwrap()
}

fn module_message(msg_type: &str, payload: Value) -> Message {
    Message::new(msg_type)
        .with_module(MODULE_ID)
        .with_payload(payload)
}

async fn read_msg(reader: &mut ReadHalf<DuplexStream>, frames: &mut FrameReader) -> Message {
    let mut buf = [0u8; 1024];
    loop {
        if let Some(msg) = frames.next_message().unwrap() {
            return msg;
        }
        let n = reader.read(&mut buf).await.unwrap();
        assert!(n > 0, "the host closed the connection");
        frames.feed(&buf[..n]);
    }
}

async fn write_msg(writer: &mut WriteHalf<DuplexStream>, msg: &Message) {
    let frame = encode_frame(msg).unwrap();
    writer.write_all(&frame).await.unwrap();
}

/// The module answers the handshake, then dies after half of a frame.
#[tokio::test]
async fn a_session_fails_when_the_module_dies_in_the_middle_of_a_frame() {
    let (host_end, module_end) = duplex(16 * 1024);
    let (host_reader, host_writer) = split(host_end);
    let host = Connection::new(host_reader, host_writer);
    let module = tokio::spawn(async move {
        let (mut reader, mut writer) = split(module_end);
        let mut frames = FrameReader::new();
        let hello = read_msg(&mut reader, &mut frames).await;
        assert_eq!(hello.msg_type, "hello");
        let ack = json!({
            "api_version": 1,
            "module_version": "0.1.0",
            "capabilities": [],
        });
        write_msg(&mut writer, &module_message("hello_ack", ack)).await;
        let start = read_msg(&mut reader, &mut frames).await;
        assert_eq!(start.msg_type, "start");
        write_msg(&mut writer, &module_message("started", json!({}))).await;
        let pong = module_message("pong", json!({}));
        let frame = encode_frame(&pong).unwrap();
        let half = frame.len() / 2;
        writer.write_all(&frame[..half]).await.unwrap();
    });

    let mut session = Session::new(host, manifest(), new_bus(), Timeouts::default());
    session.start(&Map::new()).await.unwrap();
    let (_stop_tx, mut stop_rx) = watch::channel(false);
    let (_command_tx, mut command_rx) = mpsc::channel(1);
    let idle = Duration::from_secs(5);
    let run = session.run(&mut stop_rx, &mut command_rx, idle);
    let end = timeout(WAIT, run).await.expect("the session hung");
    module.await.unwrap();
    match end {
        SessionEnd::Failed(reason) => assert!(reason.contains("closed"), "{reason}"),
        other => panic!("unexpected end: {other:?}"),
    }
}

/// A frame that stops halfway and a closed stream end the read with `Closed`.
#[tokio::test]
async fn a_frame_cut_in_half_ends_the_read_with_closed() {
    let (host_end, mut peer) = duplex(1024);
    let (reader, writer) = split(host_end);
    let mut host = Connection::new(reader, writer);
    let pong = module_message("pong", json!({}));
    let frame = encode_frame(&pong).unwrap();
    let half = frame.len() / 2;
    peer.write_all(&frame[..half]).await.unwrap();
    drop(peer);
    let result = timeout(WAIT, host.recv(WAIT)).await.unwrap();
    assert!(matches!(result, Err(HostError::Closed)));
}

/// The peer goes away while a large frame is still being written.
#[tokio::test]
async fn a_write_fails_when_the_peer_goes_away_in_the_middle() {
    let (host_end, peer) = duplex(8);
    let (reader, writer) = split(host_end);
    let mut host = Connection::new(reader, writer);
    tokio::spawn(async move {
        sleep(Duration::from_millis(50)).await;
        drop(peer);
    });
    let padding = "x".repeat(64);
    let msg = module_message("ping", json!({ "padding": padding }));
    let result = timeout(WAIT, host.send(&msg)).await.unwrap();
    assert!(matches!(result, Err(HostError::Io(_))));
}
