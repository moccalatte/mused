use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use mused_core::gateway::{Gateway, NOISE_CHUNK_SIZE};
use mused_core::media::{
    download_file_bounded, extract_history_events, is_commentary_payload, normalize_remote_path,
    parse_resources, upload_file_chunked, PlainTextChoiceStreamFilter, StreamTextDeduper,
    DEFAULT_UPLOAD_CHUNK_BYTES,
};
use mused_core::proto::{
    service_frame, ApplicationResponse, NoiseTransportFrame, ServiceFrame, ServiceRequest,
    ServiceResponse,
};
use prost::Message as ProstMessage;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;

const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";

#[test]
fn normalize_remote_path_rejects_traversal_absolute_drive_backslash_and_nul() {
    assert_eq!(
        normalize_remote_path("workspace/out/img.png").unwrap(),
        "workspace/out/img.png"
    );
    assert_eq!(
        normalize_remote_path("sandbox://workspace/a.txt").unwrap(),
        "workspace/a.txt"
    );
    assert_eq!(
        normalize_remote_path("/media/raw/workspace/a%20b.png").unwrap(),
        "workspace/a b.png"
    );

    assert!(normalize_remote_path("../secret").is_err());
    assert!(normalize_remote_path("workspace/../../etc/passwd").is_err());
    assert!(normalize_remote_path("/etc/passwd").is_err());
    assert!(normalize_remote_path(r"C:\Windows\win.ini").is_err());
    assert!(normalize_remote_path(r"workspace\file.txt").is_err());
    assert!(normalize_remote_path("workspace/a\0b.txt").is_err());
}

#[test]
fn choice_stream_filter_handles_split_chunks_inline_backticks_and_strip_when_native() {
    let wid = "widget-11111111-2222-3333-4444-555555555555";
    let mut choices = HashMap::new();
    choices.insert(wid.to_string(), vec!["Alpha".into(), "Beta".into()]);

    // Inline backticked mention must NOT be replaced
    let mut filter = PlainTextChoiceStreamFilter::with_choices(choices.clone(), false);
    let inline = format!("Use `[[hatch_widget:{wid}]]` inline.\n");
    let out = filter.push(&inline) + &filter.flush();
    assert_eq!(out, inline);

    // Split across chunks on its own line -> rendered as numbered choices when strip_when_native=false
    let mut filter2 = PlainTextChoiceStreamFilter::with_choices(choices.clone(), false);
    let mut combined = String::new();
    combined.push_str(&filter2.push("Pick one:\n[[hatch_"));
    combined.push_str(&filter2.push(&format!("widget:{wid}]]\n")));
    combined.push_str(&filter2.flush());
    assert!(combined.contains("1. Alpha"));
    assert!(combined.contains("2. Beta"));

    // strip_when_native=true -> stripped from text and recorded in emitted_choices
    let mut filter3 = PlainTextChoiceStreamFilter::with_choices(choices, true);
    let mut combined3 = String::new();
    combined3.push_str(&filter3.push("Pick one:\n[[hatch_"));
    combined3.push_str(&filter3.push(&format!("widget:{wid}]]\n")));
    combined3.push_str(&filter3.flush());
    assert_eq!(combined3, "Pick one:\n");
    assert_eq!(filter3.emitted_choices().len(), 2);
    assert_eq!(filter3.emitted_choices()[0].label, "Alpha");
    assert_eq!(filter3.emitted_choices()[1].label, "Beta");
}

#[test]
fn stream_text_deduper_handles_overlapping_final_assistant_messages_and_blank_line_separation() {
    let mut deduper = StreamTextDeduper::new();
    deduper.record_delta("Hello world");
    assert_eq!(deduper.reconcile_final("Hello world!"), "!");
    assert_eq!(deduper.reconcile_final("Hello world!"), "");

    // Distinct new paragraph -> separated by blank line
    let mut deduper2 = StreamTextDeduper::new();
    deduper2.record_delta("First paragraph.");
    assert_eq!(
        deduper2.reconcile_final("Second completely new paragraph."),
        "\n\nSecond completely new paragraph."
    );
}

#[test]
fn extract_history_events_filters_by_after_chat_event_seq() {
    let payload = json!({
        "chat_events": [
            { "seq": 3, "event_name": "message.assistant" },
            { "seq": 1, "event_name": "message.user" },
            { "seq": 5, "event_name": "message.assistant" }
        ]
    });

    let (events, max_seq) = extract_history_events(&payload, Some(2));
    assert_eq!(max_seq, 5);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["seq"].as_i64(), Some(3));
    assert_eq!(events[1]["seq"].as_i64(), Some(5));
}

#[tokio::test]
async fn upload_file_chunked_splits_payloads_into_48kb_chunks_and_enforces_download_cap() {
    let received_writes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let writes_clone = Arc::clone(&received_writes);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
        let kp = builder.generate_keypair().unwrap();
        let mut noise = builder
            .local_private_key(&kp.private)
            .build_responder()
            .unwrap();
        let mut buf = vec![0u8; 65535];

        let Some(Ok(WsMessage::Binary(m1))) = ws.next().await else {
            return;
        };
        noise.read_message(&m1, &mut buf).unwrap();
        let n2 = noise.write_message(&[], &mut buf).unwrap();
        ws.send(WsMessage::Binary(buf[..n2].to_vec().into()))
            .await
            .unwrap();
        let Some(Ok(WsMessage::Binary(m3))) = ws.next().await else {
            return;
        };
        noise.read_message(&m3, &mut buf).unwrap();
        let mut transport = noise.into_transport_mode().unwrap();
        let mut rx_chunks: HashMap<i64, HashMap<u32, Vec<u8>>> = HashMap::new();

        while let Some(Ok(WsMessage::Binary(ct))) = ws.next().await {
            let n = transport.read_message(&ct, &mut buf).unwrap();
            let ntf = NoiseTransportFrame::decode(&buf[..n]).unwrap();
            let total = ntf.total_chunks.unwrap_or(1).max(1);
            let chunk_id = ntf.chunk_id.unwrap_or(0);
            let chunk_index = ntf.chunk_index.unwrap_or(0);
            let part_payload = ntf.payload.unwrap_or_default();
            let outer = if total <= 1 {
                part_payload
            } else {
                let bucket = rx_chunks.entry(chunk_id).or_default();
                bucket.insert(chunk_index, part_payload);
                if (bucket.len() as u32) < total {
                    continue;
                }
                let done = rx_chunks.remove(&chunk_id).unwrap();
                let mut combined = Vec::new();
                for i in 0..total {
                    combined.extend_from_slice(&done[&i]);
                }
                combined
            };
            let sreq = ServiceRequest::decode(outer.as_slice()).unwrap();
            let sf = ServiceFrame::decode(sreq.payload.as_slice()).unwrap();
            if let Some(service_frame::Kind::Request(req)) = sf.kind {
                let resp_body = if req.path.starts_with("/media/raw/") {
                    vec![b'Z'; 1024]
                } else {
                    let body: Value = serde_json::from_slice(&req.body).unwrap();
                    writes_clone.lock().unwrap().push(body);
                    serde_json::to_vec(&json!({ "ok": true, "result": { "written": true } }))
                        .unwrap()
                };
                let reply = ServiceFrame {
                    stream_id: sf.stream_id,
                    kind: Some(service_frame::Kind::Response(ApplicationResponse {
                        status: 200,
                        headers: vec![],
                        body: resp_body,
                        end_body: true,
                    })),
                };
                let outer_resp = ServiceResponse {
                    payload: reply.encode_to_vec(),
                }
                .encode_to_vec();
                let parts: Vec<&[u8]> = outer_resp.chunks(NOISE_CHUNK_SIZE).collect();
                for (idx, part) in parts.iter().enumerate() {
                    let frame = NoiseTransportFrame {
                        chunk_id: Some(99),
                        chunk_index: Some(idx as u32),
                        total_chunks: Some(parts.len() as u32),
                        payload: Some(part.to_vec()),
                    }
                    .encode_to_vec();
                    let en = transport.write_message(&frame, &mut buf).unwrap();
                    ws.send(WsMessage::Binary(buf[..en].to_vec().into()))
                        .await
                        .unwrap();
                }
            }
        }
    });

    let gw = Gateway::connect_ws_url(&format!("ws://127.0.0.1:{}", addr.port()), "vm-1", None)
        .await
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let big_file = tmp.path().join("payload.bin");
    let data = vec![b'A'; DEFAULT_UPLOAD_CHUNK_BYTES * 2 + 100];
    fs::write(&big_file, &data).unwrap();

    let res = upload_file_chunked(&gw, &big_file, Some("workspace/uploads/payload.bin"), true)
        .await
        .unwrap();
    assert_eq!(res["chunks"].as_u64(), Some(3));
    {
        let calls = received_writes.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0]["append"].as_bool(), Some(false));
        assert_eq!(calls[1]["append"].as_bool(), Some(true));
        assert_eq!(calls[2]["append"].as_bool(), Some(true));
    }

    // Download with max_bytes=512 should fail on 1024-byte remote file
    let dl_dest = tmp.path().join("dl.bin");
    let err = download_file_bounded(&gw, "workspace/big.bin", &dl_dest, Some(512))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("max_bytes"));
    assert!(!dl_dest.exists());

    // Download with sufficient cap succeeds
    let written = download_file_bounded(&gw, "workspace/big.bin", &dl_dest, Some(2048))
        .await
        .unwrap();
    assert_eq!(written, 1024);
    assert_eq!(fs::read(&dl_dest).unwrap().len(), 1024);

    let _ = Duration::from_secs(1);
    gw.close().await;
}

#[test]
fn is_commentary_payload_detects_top_level_metadata_and_message_metadata_markers() {
    // Top-level markers
    assert!(is_commentary_payload(
        &json!({ "message_kind": "commentary" })
    ));
    assert!(is_commentary_payload(
        &json!({ "message_kind": " Commentary " })
    ));
    assert!(is_commentary_payload(&json!({ "public_commentary": true })));
    assert!(is_commentary_payload(&json!({ "recipient": "commentary" })));
    assert!(is_commentary_payload(&json!({ "channel": "commentary" })));

    // payload["metadata"] markers
    assert!(is_commentary_payload(&json!({
        "metadata": {
            "message_kind": "commentary",
            "public_commentary": true,
            "recipient": "commentary"
        }
    })));

    // payload["message"]["metadata"] markers
    assert!(is_commentary_payload(&json!({
        "message": {
            "metadata": {
                "channel": "commentary"
            }
        }
    })));

    // Normal assistant message returns false
    assert!(!is_commentary_payload(&json!({
        "metadata": {
            "message_kind": "message"
        }
    })));
    assert!(!is_commentary_payload(
        &json!({ "public_commentary": false })
    ));
}

#[test]
fn normalize_remote_path_and_parse_resources_handle_sandbox_uri_and_labels() {
    assert_eq!(
        normalize_remote_path("sandbox://workspace/your_files/foo.jpg").unwrap(),
        "workspace/your_files/foo.jpg"
    );
    assert!(normalize_remote_path("sandbox://workspace/../../etc/passwd").is_err());
    assert!(normalize_remote_path("sandbox:///etc/passwd").is_err());
    assert!(normalize_remote_path(r"sandbox://workspace\foo").is_err());
    assert!(normalize_remote_path("sandbox://workspace/a\0b.jpg").is_err());

    let event = json!({
        "event_name": "delta.presentation",
        "payload": {
            "data": {
                "images": [
                    {
                        "path": "sandbox://workspace/your_files/a.jpg",
                        "label": "EN Home",
                        "mime": "image/jpeg",
                        "byte_len": 12345
                    }
                ],
                "files": [
                    {
                        "path": "sandbox://workspace/archive.zip",
                        "label": "Bundle",
                        "mime": "application/zip",
                        "byte_len": 999
                    }
                ]
            }
        }
    });

    let resources = parse_resources(&event);
    assert_eq!(resources.len(), 2);

    assert_eq!(resources[0]["kind"], "image");
    assert_eq!(resources[0]["name"], "a.jpg");
    assert_eq!(resources[0]["label"], "EN Home");
    assert_eq!(resources[0]["remote_path"], "workspace/your_files/a.jpg");
    assert_eq!(resources[0]["mime_type"], "image/jpeg");
    assert_eq!(resources[0]["size_bytes"], 12345);

    assert_eq!(resources[1]["kind"], "file");
    assert_eq!(resources[1]["name"], "archive.zip");
    assert_eq!(resources[1]["label"], "Bundle");
    assert_eq!(resources[1]["remote_path"], "workspace/archive.zip");
    assert_eq!(resources[1]["mime_type"], "application/zip");
    assert_eq!(resources[1]["size_bytes"], 999);
}

#[test]
fn parse_resources_ignores_browser_task_and_hatch_browser_thumbnails_and_parses_singular_file() {
    // 1. browser_task presentation with latest_screenshot + data.images must return empty
    let browser_task_event = json!({
        "event_name": "delta.presentation",
        "payload": {
            "kind": "browser_task",
            "data": {
                "latest_screenshot": {
                    "url": "sandbox://workspace/.hatch-browser/01.jpg"
                },
                "images": [
                    {
                        "path": "sandbox://workspace/.hatch-browser/02.jpg",
                        "label": "Should Ignore"
                    }
                ]
            }
        }
    });
    assert!(parse_resources(&browser_task_event).is_empty());

    // 2. Non-browser_task event containing a .hatch-browser/ image alongside a real image filters only the thumbnail
    let mixed_images_event = json!({
        "event_name": "delta.presentation",
        "payload": {
            "kind": "image",
            "data": {
                "images": [
                    {
                        "path": "sandbox://workspace/.hatch-browser/thumb.jpg",
                        "label": "Thumb"
                    },
                    {
                        "path": "sandbox://workspace/your_files/real.png",
                        "label": "Real Screenshot",
                        "mime": "image/png",
                        "byte_len": 2048
                    }
                ]
            }
        }
    });
    let mixed = parse_resources(&mixed_images_event);
    assert_eq!(mixed.len(), 1);
    assert_eq!(mixed[0]["kind"], "image");
    assert_eq!(mixed[0]["remote_path"], "workspace/your_files/real.png");
    assert_eq!(mixed[0]["label"], "Real Screenshot");

    // 3. Singular payload.data.file
    let singular_file_event = json!({
        "event_name": "delta.presentation",
        "payload": {
            "kind": "file",
            "data": {
                "file": {
                    "path": "sandbox://workspace/your_files/yodeput-screenshots/yodeput-xyz-screenshots.zip",
                    "label": "yodeput-xyz-screenshots.zip",
                    "mime": "application/zip",
                    "byte_len": 1514230
                }
            }
        }
    });
    let files = parse_resources(&singular_file_event);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["kind"], "file");
    assert_eq!(
        files[0]["remote_path"],
        "workspace/your_files/yodeput-screenshots/yodeput-xyz-screenshots.zip"
    );
    assert_eq!(files[0]["label"], "yodeput-xyz-screenshots.zip");
    assert_eq!(files[0]["mime_type"], "application/zip");
    assert_eq!(files[0]["size_bytes"], 1514230);

    // 4. Fallback payload.kind == "image" with payload.image_path
    let fallback_image_event = json!({
        "event_name": "delta.presentation",
        "payload": {
            "kind": "image",
            "image_path": "sandbox://workspace/your_files/fallback.jpg"
        }
    });
    let fallback = parse_resources(&fallback_image_event);
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0]["kind"], "image");
    assert_eq!(
        fallback[0]["remote_path"],
        "workspace/your_files/fallback.jpg"
    );
}

#[test]
fn event_session_id_extracts_chat_thread_and_nested_task_context_ids() {
    use mused_core::media::event_session_id;

    assert_eq!(
        event_session_id(&json!({
            "event_name": "delta.presentation",
            "payload": { "task_context": { "chat_id": "sess-from-task-ctx" } }
        }))
        .as_deref(),
        Some("sess-from-task-ctx")
    );
    assert_eq!(
        event_session_id(&json!({
            "event_name": "subagent.progress",
            "payload": { "data": { "chat_id": "sess-from-data" } }
        }))
        .as_deref(),
        Some("sess-from-data")
    );
    assert_eq!(
        event_session_id(&json!({
            "event_name": "delta.text",
            "thread_id": "sess-from-thread-id",
            "payload": {}
        }))
        .as_deref(),
        Some("sess-from-thread-id")
    );
}

#[test]
fn collect_turn_reply_final_supersedes_earlier_streaming_placeholder() {
    use mused_core::media::{collect_turn_reply, find_prompt_event};

    // Live 2026-12-27 shape: image turn in the main thread — a
    // streaming placeholder, then the final reply (seq 1274) carrying
    // the image resource. The old any-streaming veto returned None
    // forever, so muse_send hung the full 360s timeout.
    let events = vec![
        json!({
            "seq": 1273, "event_name": "message.user",
            "payload": { "display_text": "draw a red circle", "session_id": "thread-main" }
        }),
        json!({
            "seq": 1274, "event_name": "message.assistant",
            "payload": {
                "display_text": "working on it",
                "session_id": "thread-main",
                "metadata": { "streaming": true }
            }
        }),
        json!({
            "seq": 1275, "event_name": "delta.presentation",
            "payload": {
                "kind": "image", "session_id": "thread-main",
                "data": { "images": [{ "path": "workspace/imagine_media/red.webp" }] }
            }
        }),
        json!({
            "seq": 1276, "event_name": "message.assistant",
            "payload": {
                "display_text": "IMAGE-DONE",
                "display_text_ready": true,
                "session_id": "thread-main"
            }
        }),
    ];
    let reply = collect_turn_reply(&events, 1272).expect("final reply must be collected");
    assert_eq!(reply["text"], json!("IMAGE-DONE"));
    assert_eq!(reply["session_id"], json!("thread-main"));
    assert_eq!(
        reply["resources"][0]["remote_path"],
        json!("workspace/imagine_media/red.webp")
    );
    assert_eq!(
        find_prompt_event(&events, 1272, "draw a red circle"),
        Some(1273)
    );
    assert_eq!(find_prompt_event(&events, 1273, "draw a red circle"), None);

    // Streaming after a *non-terminal* final still blocks: the turn
    // may be producing part two, so this is not yet the reply.
    let still_streaming = vec![
        json!({
            "seq": 10, "event_name": "message.assistant",
            "payload": { "display_text": "part one" }
        }),
        json!({
            "seq": 11, "event_name": "message.assistant",
            "payload": {
                "display_text": "part two still coming",
                "metadata": { "streaming": true }
            }
        }),
    ];
    assert!(collect_turn_reply(&still_streaming, 9).is_none());

    // But a final the server marked ready is terminal: streaming
    // after it is later work and cannot veto it (round 2 live).
    let ready_then_streaming = vec![
        json!({
            "seq": 10, "event_name": "message.assistant",
            "payload": { "display_text": "part one", "display_text_ready": true }
        }),
        json!({
            "seq": 11, "event_name": "message.assistant",
            "payload": {
                "display_text": "later work streaming",
                "metadata": { "streaming": true }
            }
        }),
    ];
    let reply = collect_turn_reply(&ready_then_streaming, 9).expect("ready final");
    assert_eq!(reply["text"], json!("part one"));

    // No final reply at all: still None, streaming or not.
    let only_streaming = vec![json!({
        "seq": 10, "event_name": "message.assistant",
        "payload": { "display_text": "…", "metadata": { "streaming": true } }
    })];
    assert!(collect_turn_reply(&only_streaming, 9).is_none());
}

#[test]
fn collect_turn_reply_live_completed_final_not_vetoed_by_later_activity() {
    use mused_core::media::{collect_turn_reply, find_prompt_event};

    // Live retest 2026-12-27 (round 2): session-less muse_send,
    // per-thread baseline 1281 (old global seq; other threads had
    // advanced the global seq meanwhile), prompt landed in the main
    // thread, completed reply at seq 1347 — yet the wait returned
    // still_running after the full 120s with partial_text "".
    // The main thread keeps working after answering, so commentary /
    // streaming / further finals from later work land after the
    // completed reply in the same history window. A reply whose
    // status is completed is terminal: later activity must neither
    // veto it nor be folded into its text.
    let events = vec![
        json!({
            "seq": 1346, "chat_event_seq": 1346, "event_name": "message.user",
            "content": "Reply with exactly: SEND-NOSESSION-OK",
            "session_id": "thread-main"
        }),
        json!({
            "seq": 1347, "chat_event_seq": 1347, "event_name": "message.assistant",
            "content": "SEND-NOSESSION-OK", "status": "completed",
            "session_id": "thread-main"
        }),
        json!({
            "seq": 1348, "event_name": "message.assistant",
            "payload": {
                "display_text": "continuing other work",
                "session_id": "thread-main",
                "metadata": { "message_kind": "commentary" }
            }
        }),
        json!({
            "seq": 1349, "event_name": "message.assistant",
            "payload": {
                "display_text": "next message still streaming",
                "session_id": "thread-main",
                "metadata": { "streaming": true }
            }
        }),
        json!({
            "seq": 1350, "event_name": "message.assistant",
            "payload": {
                "display_text": "later work final",
                "display_text_ready": true,
                "session_id": "thread-main"
            }
        }),
    ];
    assert_eq!(
        find_prompt_event(&events, 1281, "Reply with exactly: SEND-NOSESSION-OK"),
        Some(1346)
    );
    let reply = collect_turn_reply(&events, 1281).expect("completed reply must be collected");
    assert_eq!(reply["text"], json!("SEND-NOSESSION-OK"));
    assert_eq!(reply["seq"], json!(1347));
    assert_eq!(reply["session_id"], json!("thread-main"));

    // Same live shape with the fields nested under payload.
    let nested = vec![
        json!({
            "seq": 1346, "event_name": "message.user",
            "payload": { "content": "Reply with exactly: SEND-NOSESSION-OK" }
        }),
        json!({
            "seq": 1347, "event_name": "message.assistant",
            "payload": {
                "content": "SEND-NOSESSION-OK", "status": "completed",
                "session_id": "thread-main"
            }
        }),
        json!({
            "seq": 1349, "event_name": "message.assistant",
            "payload": {
                "display_text": "next message still streaming",
                "metadata": { "streaming": true }
            }
        }),
    ];
    let reply = collect_turn_reply(&nested, 1281).expect("nested completed reply");
    assert_eq!(reply["text"], json!("SEND-NOSESSION-OK"));
    assert_eq!(reply["seq"], json!(1347));
}

#[test]
fn collect_turn_reply_skips_pre_prompt_segment_instead_of_leaking_or_vetoing() {
    use mused_core::media::collect_turn_reply;

    // A previous turn's final (and its streaming tail) landing after
    // the baseline but before our prompt must neither be returned as
    // our reply nor veto our completed reply after the prompt.
    for with_streaming_tail in [true, false] {
        let mut events = vec![json!({
            "seq": 1290, "event_name": "message.assistant",
            "payload": { "display_text": "previous turn final", "status": "completed" }
        })];
        if with_streaming_tail {
            events.push(json!({
                "seq": 1291, "event_name": "message.assistant",
                "payload": {
                    "display_text": "previous turn tail",
                    "metadata": { "streaming": true }
                }
            }));
        }
        events.extend([
            json!({
                "seq": 1346, "event_name": "message.user",
                "payload": { "display_text": "Reply with exactly: SEND-NOSESSION-OK" }
            }),
            json!({
                "seq": 1347, "event_name": "message.assistant",
                "payload": { "content": "SEND-NOSESSION-OK", "status": "completed" }
            }),
            json!({
                "seq": 1348, "event_name": "message.assistant",
                "payload": {
                    "display_text": "later streaming",
                    "metadata": { "streaming": true }
                }
            }),
        ]);
        let reply =
            collect_turn_reply(&events, 1281).expect("reply after our prompt must be collected");
        assert_eq!(reply["text"], json!("SEND-NOSESSION-OK"));
        assert_eq!(reply["seq"], json!(1347));
    }

    // Reply at/below the baseline is never the waited turn, even
    // when it is the only completed reply in the window.
    let stale = vec![json!({
        "seq": 1281, "event_name": "message.assistant",
        "content": "old reply", "status": "completed"
    })];
    assert!(collect_turn_reply(&stale, 1281).is_none());
}

#[test]
fn collect_turn_reply_session_id_never_comes_from_outside_the_reply_segment() {
    use mused_core::media::{collect_reply_after_prompt, collect_turn_reply};

    // Verifier-final B3 probe: a pre-baseline event from another
    // thread named the session, the actual reply named none, and the
    // reply was labelled with the other thread's session (which the
    // final approval sweep then auto-approved against). Session id
    // comes only from the reply segment's own turn events; absent
    // there it is null, never a guess from history.
    let events = vec![
        json!({
            "seq": 10, "event_name": "message.assistant",
            "session_id": "s-other",
            "payload": { "display_text": "old", "status": "completed" }
        }),
        json!({
            "seq": 20, "event_name": "message.assistant",
            "payload": { "display_text": "new reply", "status": "completed" }
        }),
    ];
    let reply = collect_turn_reply(&events, 15).expect("new reply");
    assert_eq!(reply["text"], json!("new reply"));
    assert_eq!(reply["session_id"], json!(null));

    // Same leak through a previous segment after the baseline: the
    // earlier turn's session must not label our prompt's reply.
    let segmented = vec![
        json!({
            "seq": 16, "event_name": "message.user",
            "payload": { "display_text": "their prompt" }
        }),
        json!({
            "seq": 17, "event_name": "message.assistant",
            "session_id": "s-other",
            "payload": { "display_text": "their reply", "status": "completed" }
        }),
        json!({
            "seq": 18, "event_name": "message.user",
            "payload": { "display_text": "our prompt" }
        }),
        json!({
            "seq": 19, "event_name": "message.assistant",
            "payload": { "display_text": "our reply", "status": "completed" }
        }),
    ];
    let reply = collect_reply_after_prompt(&segmented, 15, "our prompt").expect("our reply");
    assert_eq!(reply["text"], json!("our reply"));
    assert_eq!(reply["session_id"], json!(null));

    // A session named by the reply segment itself is still reported.
    let named = vec![
        json!({
            "seq": 10, "event_name": "message.assistant",
            "session_id": "s-other",
            "payload": { "display_text": "old", "status": "completed" }
        }),
        json!({
            "seq": 20, "event_name": "message.assistant",
            "session_id": "s-mine",
            "payload": { "display_text": "new reply", "status": "completed" }
        }),
    ];
    let reply = collect_turn_reply(&named, 15).expect("named reply");
    assert_eq!(reply["session_id"], json!("s-mine"));
}

#[test]
fn collect_turn_reply_non_terminal_final_still_vetoed_until_segment_closes() {
    use mused_core::media::collect_turn_reply;

    // No terminal marker (no completed status, text not marked
    // ready) plus streaming after it in an open segment: the turn
    // may still be producing part two, so keep waiting.
    let open = vec![
        json!({
            "seq": 10, "event_name": "message.user",
            "payload": { "display_text": "hi" }
        }),
        json!({
            "seq": 11, "event_name": "message.assistant",
            "payload": { "display_text": "part one" }
        }),
        json!({
            "seq": 12, "event_name": "message.assistant",
            "payload": {
                "display_text": "part two still coming",
                "metadata": { "streaming": true }
            }
        }),
    ];
    assert!(collect_turn_reply(&open, 9).is_none());

    // Once a new user turn closes the segment, that streaming tail
    // is stale history; the segment's final is the completed reply
    // for the earlier prompt, not the later turn's reply.
    let mut closed = open.clone();
    closed.extend([
        json!({
            "seq": 13, "event_name": "message.user",
            "payload": { "display_text": "next question" }
        }),
        json!({
            "seq": 14, "event_name": "message.assistant",
            "payload": { "display_text": "next answer", "status": "completed" }
        }),
    ]);
    let reply = collect_turn_reply(&closed, 9).expect("closed segment final");
    assert_eq!(reply["text"], json!("part one"));
    assert_eq!(reply["seq"], json!(11));
}

#[test]
fn collect_reply_after_prompt_live_round3_shape() {
    use mused_core::media::{collect_reply_after_prompt, collect_turn_reply, find_prompt_event};

    // Live 2026-12-27 round 3: session-less muse_send, discovery
    // resolved the main thread with baseline 1358 (the previous
    // turn's completed final), our prompt recorded at seq 1361,
    // completed final at 1362 seconds later — yet the wait returned
    // still_running after 120s. History is sparse (global seq
    // interleaved across threads; only message events in window).
    let prompt = "Reply with exactly: SEND-NOSESSION-FINAL-OK";
    let events = vec![
        json!({
            "seq": 969, "event_name": "message.user",
            "payload": { "content": "old question", "session_id": "thread-main" }
        }),
        json!({
            "seq": 1062, "event_name": "message.assistant",
            "payload": { "content": "old answer", "status": "completed",
                         "session_id": "thread-main" }
        }),
        json!({
            "seq": 1273, "event_name": "message.user",
            "payload": { "content": "draw a red circle", "session_id": "thread-main" }
        }),
        json!({
            "seq": 1346, "event_name": "message.user",
            "payload": { "content": "Reply with exactly: SEND-NOSESSION-OK",
                         "session_id": "thread-main" }
        }),
        json!({
            "seq": 1347, "event_name": "message.assistant",
            "payload": { "content": "SEND-NOSESSION-OK", "status": "completed",
                         "session_id": "thread-main" }
        }),
        json!({
            "seq": 1357, "event_name": "message.user",
            "payload": { "content": "Reply with exactly: SEND-NOSESSION-2",
                         "session_id": "thread-main" }
        }),
        json!({
            "seq": 1358, "event_name": "message.assistant",
            "payload": { "content": "SEND-NOSESSION-2", "status": "completed",
                         "session_id": "thread-main" }
        }),
        json!({
            "seq": 1361, "event_name": "message.user",
            "payload": { "content": prompt, "session_id": "thread-main" }
        }),
        json!({
            "seq": 1362, "event_name": "message.assistant",
            "payload": { "content": "SEND-NOSESSION-FINAL-OK", "status": "completed",
                         "session_id": "thread-main" }
        }),
    ];
    assert_eq!(find_prompt_event(&events, 1358, prompt), Some(1361));
    let reply = collect_reply_after_prompt(&events, 1358, prompt)
        .expect("round-3 completed final must be collected");
    assert_eq!(reply["text"], json!("SEND-NOSESSION-FINAL-OK"));
    assert_eq!(reply["seq"], json!(1362));
    // Unanchored segment logic agrees and does not leak the
    // pre-baseline 1357/1358 segment.
    let reply = collect_turn_reply(&events, 1358).expect("segment reply");
    assert_eq!(reply["text"], json!("SEND-NOSESSION-FINAL-OK"));
    assert_eq!(reply["seq"], json!(1362));

    // Same final with display_text_ready explicitly false beside the
    // terminal status: the server has finished the message, so the
    // display flag must not veto a completed reply.
    let mut not_ready = events.clone();
    not_ready[8]["payload"]["display_text_ready"] = json!(false);
    let reply = collect_reply_after_prompt(&not_ready, 1358, prompt)
        .expect("completed final must not be vetoed by display_text_ready=false");
    assert_eq!(reply["text"], json!("SEND-NOSESSION-FINAL-OK"));

    // But display_text_ready=false without a terminal status still
    // vetoes: the text may not be final yet.
    let mut pending = events.clone();
    pending[8]["payload"]
        .as_object_mut()
        .unwrap()
        .remove("status");
    pending[8]["payload"]["display_text_ready"] = json!(false);
    assert!(collect_reply_after_prompt(&pending, 1358, prompt).is_none());
}

#[test]
fn debug_event_classification_names_veto_without_content() {
    use mused_core::media::debug_event_classification;

    // MUSED_DEBUG_WAIT=1 lines must name the collect decision per
    // event without leaking message text.
    let cases = [
        (
            json!({ "seq": 1361, "event_name": "message.user",
                    "payload": { "content": "secret prompt text" } }),
            "seq=1361 name=message.user status=- class=user_prompt",
        ),
        (
            json!({ "seq": 1362, "event_name": "message.assistant",
                    "payload": { "content": "secret reply text", "status": "completed",
                                 "display_text_ready": false } }),
            "seq=1362 name=message.assistant status=completed class=reply_terminal",
        ),
        (
            json!({ "seq": 1363, "event_name": "message.assistant",
                    "payload": { "content": "secret", "display_text_ready": false } }),
            "seq=1363 name=message.assistant status=- class=veto_display_not_ready",
        ),
        (
            json!({ "seq": 1364, "event_name": "message.assistant",
                    "payload": { "content": "secret", "status": "completed",
                                 "reply_to_message_id": "msg-1" } }),
            "seq=1364 name=message.assistant status=completed class=veto_reply_to",
        ),
        (
            json!({ "seq": 1358, "event_name": "message.assistant",
                    "payload": { "content": "secret", "status": "completed" } }),
            "seq=1358 name=message.assistant status=completed class=pre_baseline",
        ),
    ];
    for (ev, expected) in cases {
        // No segment context: a reply_to final is vetoed, as before.
        let line = debug_event_classification(&ev, 1358, &[], false);
        assert_eq!(line, expected);
        assert!(
            !line.contains("secret"),
            "debug line leaked content: {line}"
        );
    }
}

#[test]
fn collect_reply_to_naming_our_prompt_is_the_normal_final() {
    use mused_core::media::{collect_reply_after_prompt, collect_turn_reply};

    // Live 2026-12-27 debug (MUSED_DEBUG_WAIT=1): prompt seq 1371,
    // completed final seq 1372 class=veto_reply_to, decision=none
    // for 58 polls. The main-thread final carries
    // reply_to_message_id naming the user prompt and no is_thread;
    // that is ownership proof, not a thread-reply leak.
    let prompt = "Reply with exactly: SEND-REPLYTO-OK";
    let events = vec![
        json!({
            "seq": 1371, "event_name": "message.user",
            "payload": { "content": prompt, "message_id": "msg-prompt-1371",
                         "session_id": "thread-main" }
        }),
        json!({
            "seq": 1372, "event_name": "message.assistant",
            "payload": { "content": "SEND-REPLYTO-OK", "status": "completed",
                         "reply_to_message_id": "msg-prompt-1371",
                         "session_id": "thread-main" }
        }),
    ];
    let reply = collect_reply_after_prompt(&events, 1370, prompt)
        .expect("final naming our prompt must be collected");
    assert_eq!(reply["text"], json!("SEND-REPLYTO-OK"));
    assert_eq!(reply["seq"], json!(1372));
    // Unanchored segment logic accepts the same proof: the final
    // names its own segment's prompt.
    let reply = collect_turn_reply(&events, 1370).expect("segment final naming its prompt");
    assert_eq!(reply["text"], json!("SEND-REPLYTO-OK"));

    // Flat shape, ids at the top level, numeric prompt id matched
    // against a string reply_to.
    let flat = vec![
        json!({
            "seq": 1371, "event_name": "message.user",
            "content": prompt, "message_id": 1371
        }),
        json!({
            "seq": 1372, "event_name": "message.assistant",
            "content": "SEND-REPLYTO-OK", "status": "completed",
            "reply_to_message_id": "1371"
        }),
    ];
    let reply = collect_reply_after_prompt(&flat, 1370, prompt).expect("flat owned final");
    assert_eq!(reply["seq"], json!(1372));

    // A streaming placeholder naming our prompt is superseded by
    // the final, same as one without reply_to.
    let streaming_first = vec![
        json!({
            "seq": 1371, "event_name": "message.user",
            "payload": { "content": prompt, "message_id": "msg-prompt-1371" }
        }),
        json!({
            "seq": 1372, "event_name": "message.assistant",
            "payload": { "display_text": "working on it",
                         "reply_to_message_id": "msg-prompt-1371",
                         "metadata": { "streaming": true } }
        }),
        json!({
            "seq": 1373, "event_name": "message.assistant",
            "payload": { "content": "SEND-REPLYTO-OK", "status": "completed",
                         "reply_to_message_id": "msg-prompt-1371" }
        }),
    ];
    let reply = collect_reply_after_prompt(&streaming_first, 1370, prompt)
        .expect("owned final after owned streaming placeholder");
    assert_eq!(reply["text"], json!("SEND-REPLYTO-OK"));
    assert_eq!(reply["seq"], json!(1373));
}

#[test]
fn collect_reply_to_naming_another_message_stays_vetoed() {
    use mused_core::media::{collect_reply_after_prompt, collect_turn_reply};

    // The prompt's id is readable and the final names a different
    // message: a thread reply answering something else must not
    // leak into this turn, terminal or not, anchored or not.
    let prompt = "Reply with exactly: SEND-REPLYTO-OK";
    let foreign = vec![
        json!({
            "seq": 1371, "event_name": "message.user",
            "payload": { "content": prompt, "message_id": "msg-ours" }
        }),
        json!({
            "seq": 1372, "event_name": "message.assistant",
            "payload": { "content": "thread reply for someone else",
                         "status": "completed",
                         "reply_to_message_id": "msg-other" }
        }),
    ];
    assert!(collect_reply_after_prompt(&foreign, 1370, prompt).is_none());
    assert!(collect_turn_reply(&foreign, 1370).is_none());

    // A foreign final interleaved before our own final neither
    // leaks its text nor vetoes ours.
    let mut mixed = foreign.clone();
    mixed.push(json!({
        "seq": 1373, "event_name": "message.assistant",
        "payload": { "content": "SEND-REPLYTO-OK", "status": "completed",
                     "reply_to_message_id": "msg-ours" }
    }));
    let reply = collect_reply_after_prompt(&mixed, 1370, prompt).expect("our final");
    assert_eq!(reply["text"], json!("SEND-REPLYTO-OK"));
    assert_eq!(reply["seq"], json!(1373));
}

#[test]
fn collect_reply_to_unknown_ownership_needs_anchor_and_terminal() {
    use mused_core::media::{collect_reply_after_prompt, collect_turn_reply};

    // Prompt event carries no readable message id, so the final's
    // reply_to cannot be compared. In the anchored segment (exact
    // prompt proven, final after it, before the next user message)
    // a terminal final is the normal live shape and collects;
    // anything weaker stays vetoed.
    let prompt = "Reply with exactly: SEND-REPLYTO-OK";
    let terminal = vec![
        json!({
            "seq": 1371, "event_name": "message.user",
            "payload": { "content": prompt, "session_id": "thread-main" }
        }),
        json!({
            "seq": 1372, "event_name": "message.assistant",
            "payload": { "content": "SEND-REPLYTO-OK", "status": "completed",
                         "reply_to_message_id": "msg-unreadable-prompt",
                         "session_id": "thread-main" }
        }),
    ];
    let reply = collect_reply_after_prompt(&terminal, 1370, prompt)
        .expect("anchored terminal final with unknown ownership");
    assert_eq!(reply["text"], json!("SEND-REPLYTO-OK"));
    // Unanchored, the same window proves nothing about whose turn
    // this is: veto stands.
    assert!(collect_turn_reply(&terminal, 1370).is_none());

    // Non-terminal (no completed status, text not marked ready):
    // keep waiting rather than surface a possible thread reply.
    let mut non_terminal = terminal.clone();
    non_terminal[1]["payload"]
        .as_object_mut()
        .unwrap()
        .remove("status");
    assert!(collect_reply_after_prompt(&non_terminal, 1370, prompt).is_none());

    // Display text marked ready is a terminal marker too.
    let mut ready = non_terminal.clone();
    ready[1]["payload"]["display_text_ready"] = json!(true);
    let reply = collect_reply_after_prompt(&ready, 1370, prompt)
        .expect("anchored display-ready final with unknown ownership");
    assert_eq!(reply["seq"], json!(1372));

    // No user prompt in the window at all (aged out / below the
    // baseline): a reply_to final is never collected unanchored.
    let no_prompt = vec![json!({
        "seq": 1372, "event_name": "message.assistant",
        "payload": { "content": "SEND-REPLYTO-OK", "status": "completed",
                     "reply_to_message_id": "msg-unreadable-prompt" }
    })];
    assert!(collect_turn_reply(&no_prompt, 1370).is_none());

    // An empty reply_to names nothing: absent, not a veto.
    let mut empty_reply_to = terminal.clone();
    empty_reply_to[1]["payload"]["reply_to_message_id"] = json!("");
    let reply = collect_reply_after_prompt(&empty_reply_to, 1370, prompt)
        .expect("empty reply_to is absent");
    assert_eq!(reply["seq"], json!(1372));
    assert!(collect_turn_reply(&empty_reply_to, 1370).is_some());
}

#[test]
fn debug_event_classification_uses_segment_context_for_reply_to() {
    use mused_core::media::debug_event_classification;

    // The debug class must agree with collect: owned or
    // anchored-terminal reply_to finals are reply_terminal, a
    // foreign one stays veto_reply_to.
    let ev = json!({
        "seq": 1372, "event_name": "message.assistant",
        "payload": { "content": "secret", "status": "completed",
                     "reply_to_message_id": "msg-ours" }
    });
    let ours = vec!["msg-ours".to_string()];
    assert_eq!(
        debug_event_classification(&ev, 1370, &ours, true),
        "seq=1372 name=message.assistant status=completed class=reply_terminal"
    );
    assert_eq!(
        debug_event_classification(&ev, 1370, &ours, false),
        "seq=1372 name=message.assistant status=completed class=reply_terminal"
    );
    let theirs = vec!["msg-other".to_string()];
    assert_eq!(
        debug_event_classification(&ev, 1370, &theirs, true),
        "seq=1372 name=message.assistant status=completed class=veto_reply_to"
    );
    assert_eq!(
        debug_event_classification(&ev, 1370, &[], true),
        "seq=1372 name=message.assistant status=completed class=reply_terminal"
    );
    assert_eq!(
        debug_event_classification(&ev, 1370, &[], false),
        "seq=1372 name=message.assistant status=completed class=veto_reply_to"
    );
}
