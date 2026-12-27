//! Regression tests: generated media must reach ACP clients as native
//! content blocks (image/audio/resource), not as markdown pointing at a
//! path on the agent host that a remote client cannot open.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use mused_acp::local_fs::{
    ClientFsCaps, ClientFsError, ClientFsRequester, ClientTerminalError, ClientTerminalRequester,
    ConfinedWorkspaceFS,
};
use mused_acp::mcp_bridge::SessionMcpBridge;
use mused_acp::permissions::{PermissionGate, PermissionRequestError, PermissionRequester};
use mused_acp::protocol::{
    ContentBlock, FsReadTextFileParams, FsWriteTextFileParams, RequestPermissionParams,
    RequestPermissionResult, SessionUpdate, TerminalCreateParams, TerminalCreateResult,
    TerminalExitStatus, TerminalIdParams, TerminalOutputResult, TerminalWaitForExitResult,
};
use mused_acp::sessions::AcpMode;
use mused_acp::streaming::{
    attachment_content_blocks_with_delivery, client_file_uri, media_content_block,
    media_content_block_with_cap, media_delivery_blocks, run_muse_turn, AcpClientSink, MuseBackend,
    MuseEventStream, TurnParams, TurnResult, VmImageStreamFilter, MAX_INLINE_BLOCK_JSON_CHARS,
};
use mused_core::config::{resolve_paths, EnvMap, MusedPaths};
use mused_core::gateway::SubscriptionNext;
use mused_core::usage::{TopupInfo, UsageInfo, UsageMetrics};
use mused_core::workspace::WorkspaceStateStore;
use mused_core::MusedError;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

fn png_bytes(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([(x % 251) as u8, (y % 241) as u8, ((x + y) % 239) as u8])
    });
    let mut buf = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Png)
        .unwrap();
    buf
}

#[test]
fn generated_image_becomes_acp_image_block_with_base64_data() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("solar-panel.png");
    let bytes = png_bytes(64, 48);
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block(&path, "Solar panel 3D", "image/png", "image");

    assert_eq!(block.block_type, "image");
    assert_eq!(block.mime_type.as_deref(), Some("image/png"));
    let data = block.data.as_deref().expect("image block carries data");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(data)
        .expect("data is valid base64");
    assert_eq!(decoded, bytes);
    assert_eq!(&decoded[..8], b"\x89PNG\r\n\x1a\n");

    // Wire shape per ACP spec: {type:"image", data, mimeType} — no local
    // path a remote client would try (and fail) to open.
    let wire = serde_json::to_value(&block).unwrap();
    assert_eq!(wire["type"], json!("image"));
    assert_eq!(wire["mimeType"], json!("image/png"));
    assert!(wire.get("data").is_some());
    assert!(wire.get("text").is_none());
    assert!(!wire.to_string().contains(&tmp.path().display().to_string()));
}

#[test]
fn image_mime_is_sniffed_from_magic_bytes_not_the_label() {
    let tmp = TempDir::new().unwrap();
    // WebP payload in a .png-named file with a png mime claim.
    let path = tmp.path().join("render.png");
    let mut bytes = b"RIFF".to_vec();
    bytes.extend_from_slice(&[0x24, 0, 0, 0]);
    bytes.extend_from_slice(b"WEBPVP8 ");
    bytes.extend_from_slice(&[0u8; 32]);
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block(&path, "Render", "image/png", "image");
    assert_eq!(block.block_type, "image");
    assert_eq!(block.mime_type.as_deref(), Some("image/webp"));
}

#[test]
fn oversize_image_is_reencoded_under_the_cap() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("huge.png");
    // Noisy PNG that compresses poorly, well over a small test cap.
    let bytes = png_bytes(800, 800);
    assert!(bytes.len() > 64 * 1024, "fixture must exceed the cap");
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block_with_cap(&path, "Huge", "image/png", "image", 64 * 1024);

    assert_eq!(
        block.block_type, "image",
        "still an inline image: {block:?}"
    );
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(block.data.as_deref().unwrap())
        .unwrap();
    assert!(
        decoded.len() <= 64 * 1024,
        "re-encoded image fits the cap: {} bytes",
        decoded.len()
    );
    // Re-encoded payload is a real decodable image.
    let img = image::load_from_memory(&decoded).expect("decodable image");
    assert!(img.width() <= 800 && img.height() <= 800);
}

#[test]
fn large_generated_webp_is_compressed_under_client_block_cap() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("solar-panel.webp");
    // Deterministic noise: a 1600x1600 generated image whose WebP payload
    // is far above a strict client's 64 KiB serialized-block bound.
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u8
    };
    let img = image::RgbImage::from_fn(1600, 1200, |_, _| image::Rgb([next(), next(), next()]));
    let mut bytes = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut bytes), image::ImageFormat::WebP)
        .unwrap();
    assert!(bytes.len() > 256 * 1024, "fixture must be oversize");
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block(&path, "Solar panel 3D", "image/webp", "image");

    assert_eq!(block.block_type, "image", "still inline: {block:?}");
    assert_eq!(block.mime_type.as_deref(), Some("image/jpeg"));
    let wire = serde_json::to_string(&block).unwrap();
    assert!(
        wire.encode_utf16().count() <= MAX_INLINE_BLOCK_JSON_CHARS,
        "serialized block {} chars exceeds target {}",
        wire.encode_utf16().count(),
        MAX_INLINE_BLOCK_JSON_CHARS
    );
    assert!(wire.encode_utf16().count() <= 64 * 1024);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(block.data.as_deref().unwrap())
        .unwrap();
    assert_eq!(&decoded[..3], b"\xff\xd8\xff", "JPEG magic bytes");
    let img = image::load_from_memory(&decoded).expect("decodable JPEG");
    assert!(img.width() < 1600 && img.height() < 1200);
    assert_eq!(img.width() * 3, img.height() * 4, "aspect ratio preserved");
}

#[test]
fn default_oversize_audio_and_video_fall_back_to_resource_link() {
    let tmp = TempDir::new().unwrap();
    for (name, mime, kind) in [
        ("note.mp3", "audio/mpeg", "audio"),
        ("clip.mp4", "video/mp4", "video"),
        ("report.pdf", "application/pdf", "file"),
    ] {
        let path = tmp.path().join(name);
        fs::write(&path, vec![7u8; 100 * 1024]).unwrap();
        let block = media_content_block(&path, name, mime, kind);
        assert_eq!(block.block_type, "resource_link", "{name}");
        assert_eq!(block.size, Some(100 * 1024), "{name}");
        assert!(
            serde_json::to_string(&block)
                .unwrap()
                .encode_utf16()
                .count()
                <= MAX_INLINE_BLOCK_JSON_CHARS,
            "{name} fallback block itself fits"
        );
    }
}

#[test]
fn undecodable_oversize_image_falls_back_to_resource_link() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("huge.webp");
    let mut bytes = b"RIFF".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(b"WEBP");
    bytes.resize(128 * 1024, 0xAB);
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block_with_cap(&path, "Huge", "image/webp", "image", 1024);

    assert_eq!(block.block_type, "resource_link");
    assert_eq!(block.name.as_deref(), Some("Huge"));
    assert_eq!(block.mime_type.as_deref(), Some("image/webp"));
    assert_eq!(block.size, Some(bytes.len() as u64));
    assert!(block
        .uri
        .as_deref()
        .is_some_and(|u| u.starts_with("file://")));
}

#[test]
fn non_image_media_travels_as_embedded_resource_or_audio_block() {
    let tmp = TempDir::new().unwrap();

    let video = tmp.path().join("clip.mp4");
    fs::write(&video, b"\x00\x00\x00\x18ftypmp42fake-video-bytes").unwrap();
    let block = media_content_block(&video, "clip.mp4", "video/mp4", "video");
    assert_eq!(block.block_type, "resource");
    let resource = block.resource.as_ref().expect("embedded resource");
    assert_eq!(resource["mimeType"], json!("video/mp4"));
    let blob = resource["blob"].as_str().expect("blob carries the bytes");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .unwrap();
    assert_eq!(decoded, b"\x00\x00\x00\x18ftypmp42fake-video-bytes");

    let audio = tmp.path().join("note.mp3");
    fs::write(&audio, b"ID3fake-audio").unwrap();
    let block = media_content_block(&audio, "note.mp3", "audio/mpeg", "audio");
    assert_eq!(block.block_type, "audio");
    assert_eq!(block.mime_type.as_deref(), Some("audio/mpeg"));
    assert!(block.data.is_some());
}

#[test]
fn oversize_non_image_falls_back_to_resource_link_with_size() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("movie.mp4");
    fs::write(&path, vec![7u8; 4096]).unwrap();

    let block = media_content_block_with_cap(&path, "movie.mp4", "video/mp4", "video", 1024);
    assert_eq!(block.block_type, "resource_link");
    assert_eq!(block.size, Some(4096));
    assert_eq!(block.mime_type.as_deref(), Some("video/mp4"));
}

#[test]
fn missing_file_degrades_to_resource_link_not_a_dead_chip() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("gone.png");
    let block = media_content_block(&path, "Gone", "image/png", "image");
    assert_eq!(block.block_type, "resource_link");
    assert_eq!(block.name.as_deref(), Some("Gone"));
}

#[test]
fn text_block_wire_shape_is_unchanged() {
    let block = ContentBlock::new("hello");
    assert_eq!(
        serde_json::to_value(&block).unwrap(),
        json!({ "type": "text", "text": "hello" })
    );
}

// ---------------------------------------------------------------------------
// Full-file delivery into a client-side workspace (round 3)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockFs {
    writes: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl ClientFsRequester for MockFs {
    async fn read_text_file(&self, _params: FsReadTextFileParams) -> Result<String, ClientFsError> {
        Err(ClientFsError::NotFound)
    }

    async fn write_text_file(&self, params: FsWriteTextFileParams) -> Result<(), ClientFsError> {
        self.writes.lock().await.push((params.path, params.content));
        Ok(())
    }
}

struct MockTerm {
    creates: Mutex<Vec<TerminalCreateParams>>,
    exit_code: i32,
    output: String,
}

#[async_trait]
impl ClientTerminalRequester for MockTerm {
    async fn create(
        &self,
        params: TerminalCreateParams,
    ) -> Result<TerminalCreateResult, ClientTerminalError> {
        self.creates.lock().await.push(params);
        Ok(TerminalCreateResult {
            terminal_id: "term-1".to_string(),
        })
    }

    async fn output(
        &self,
        _params: TerminalIdParams,
    ) -> Result<TerminalOutputResult, ClientTerminalError> {
        Ok(TerminalOutputResult {
            output: self.output.clone(),
            truncated: false,
            exit_status: Some(TerminalExitStatus {
                exit_code: Some(self.exit_code),
                signal: None,
            }),
        })
    }

    async fn wait_for_exit(
        &self,
        _params: TerminalIdParams,
    ) -> Result<TerminalWaitForExitResult, ClientTerminalError> {
        Ok(TerminalWaitForExitResult {
            exit_code: Some(self.exit_code),
            signal: None,
        })
    }

    async fn kill(&self, _params: TerminalIdParams) -> Result<(), ClientTerminalError> {
        Ok(())
    }

    async fn release(&self, _params: TerminalIdParams) -> Result<(), ClientTerminalError> {
        Ok(())
    }
}

struct MockPerm {
    requests: Mutex<Vec<RequestPermissionParams>>,
    option_id: &'static str,
}

#[async_trait]
impl PermissionRequester for MockPerm {
    async fn request_permission(
        &self,
        params: RequestPermissionParams,
    ) -> Result<RequestPermissionResult, PermissionRequestError> {
        self.requests.lock().await.push(params);
        Ok(RequestPermissionResult::selected(self.option_id))
    }
}

struct Harness {
    fs: Arc<ConfinedWorkspaceFS>,
    client_fs: Arc<MockFs>,
    term: Arc<MockTerm>,
    perm: Arc<MockPerm>,
}

/// Remote-workspace harness. `term_output` is what every terminal command
/// echoes; delivery success requires it to be the payload byte count.
fn harness(
    cwd: &str,
    write_cap: bool,
    terminal: bool,
    option_id: &'static str,
    term_exit: i32,
    term_output: String,
) -> Harness {
    let client_fs = Arc::new(MockFs::default());
    let term = Arc::new(MockTerm {
        creates: Mutex::new(Vec::new()),
        exit_code: term_exit,
        output: term_output,
    });
    let perm = Arc::new(MockPerm {
        requests: Mutex::new(Vec::new()),
        option_id,
    });
    let gate = Arc::new(PermissionGate::new(Some(AcpMode::Ask), None));
    let fs = ConfinedWorkspaceFS::new_remote(
        "s1",
        cwd,
        None,
        ClientFsCaps {
            read_text_file: write_cap,
            write_text_file: write_cap,
        },
        Some(Arc::clone(&client_fs) as Arc<dyn ClientFsRequester>),
        Some(Arc::clone(&perm) as Arc<dyn PermissionRequester>),
        gate,
    )
    .unwrap()
    .with_terminal(
        terminal,
        terminal.then(|| Arc::clone(&term) as Arc<dyn ClientTerminalRequester>),
    );
    Harness {
        fs: Arc::new(fs),
        client_fs,
        term,
        perm,
    }
}

#[tokio::test]
async fn deliver_binary_via_parts_to_windows_workspace() {
    let bytes: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let h = harness(
        r"C:\Users\takea\quick-chats\abc",
        true,
        true,
        "allow_once",
        0,
        format!("{}\r\n", bytes.len()),
    );

    let dest =
        h.fs.deliver_media_file("photo.png", &bytes, CancellationToken::new())
            .await
            .unwrap()
            .expect("delivered");

    // <remote_cwd>/mused-media/photo-<hash8>.png, forward slashes.
    let prefix = "C:/Users/takea/quick-chats/abc/mused-media/photo-";
    assert!(dest.starts_with(prefix), "{dest}");
    assert!(dest.ends_with(".png"), "{dest}");
    let hash8 = &dest[prefix.len()..dest.len() - 4];
    assert_eq!(hash8.len(), 8);
    assert!(hash8.chars().all(|c| c.is_ascii_hexdigit()));

    // Parts: 200_000 bytes -> 266_668 base64 chars -> 3 parts, each
    // <=128 KiB chars, reassembling to the exact payload.
    let writes = h.client_fs.writes.lock().await;
    assert_eq!(writes.len(), 3);
    for (idx, (path, content)) in writes.iter().enumerate() {
        assert_eq!(path, &format!("{dest}.b64.part{idx:06}"), "part path {idx}");
        assert!(content.len() <= 128 * 1024);
    }
    let joined: String = writes.iter().map(|(_, c)| c.as_str()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(joined)
        .unwrap();
    assert_eq!(decoded, bytes);
    drop(writes);

    // Exactly one terminal command: PowerShell decode + size check +
    // move + part cleanup, cwd = workspace root.
    let creates = h.term.creates.lock().await;
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].command, "powershell");
    assert_eq!(
        creates[0].cwd.as_deref(),
        Some("C:/Users/takea/quick-chats/abc")
    );
    let script = creates[0].args.last().unwrap();
    assert!(script.contains("FromBase64String"), "{script}");
    assert!(script.contains("part count"), "{script}");
    assert!(script.contains(&format!("'{dest}'")), "{script}");
    assert!(script.contains("Remove-Item"), "{script}");
    drop(creates);

    // One permission prompt, titled with name + size.
    let requests = h.perm.requests.lock().await;
    assert_eq!(requests.len(), 1);
    let title = requests[0].tool_call.title.as_deref().unwrap_or("");
    assert!(title.contains("Save generated media"), "{title}");
    assert!(title.contains("200000 bytes"), "{title}");
}

#[tokio::test]
async fn deliver_rejects_traversal_secret_and_reserved_names() {
    let h = harness(
        r"C:\Users\takea\project",
        true,
        true,
        "allow_once",
        0,
        "3\n".to_string(),
    );
    for bad in [
        "../evil.png",
        "a/b.png",
        r"a\b.png",
        ".env",
        "id_rsa",
        "CON.png",
        "",
        "..",
        "evil\0.png",
    ] {
        let out =
            h.fs.deliver_media_file(bad, b"abc", CancellationToken::new())
                .await
                .unwrap();
        assert_eq!(out, None, "{bad:?} must not deliver");
    }
    // No prompt, no write, no terminal for rejected names.
    assert!(h.perm.requests.lock().await.is_empty());
    assert!(h.client_fs.writes.lock().await.is_empty());
    assert!(h.term.creates.lock().await.is_empty());

    // Weird-but-legal names are sanitized, not rejected.
    let dest =
        h.fs.deliver_media_file("my photo (final)!.png", b"abc", CancellationToken::new())
            .await
            .unwrap()
            .expect("sanitized name delivers");
    assert!(dest.contains("my photo (final)-"), "{dest}");
    assert!(!dest.contains('!'), "{dest}");
}

#[tokio::test]
async fn deliver_permission_denied_falls_back_without_writing() {
    let h = harness(
        r"C:\Users\takea\project",
        true,
        true,
        "reject_once",
        0,
        "3\n".to_string(),
    );
    let out =
        h.fs.deliver_media_file("photo.png", b"abc", CancellationToken::new())
            .await
            .unwrap();
    assert_eq!(out, None);
    assert_eq!(h.perm.requests.lock().await.len(), 1);
    assert!(h.client_fs.writes.lock().await.is_empty());
    assert!(h.term.creates.lock().await.is_empty());
}

#[tokio::test]
async fn deliver_fs_only_binary_is_none_but_text_writes_directly() {
    let h = harness(
        r"C:\Users\takea\project",
        true,
        false,
        "allow_once",
        0,
        String::new(),
    );
    // Binary without terminal: no transport, and no pointless prompt.
    let out =
        h.fs.deliver_media_file(
            "photo.png",
            b"\x89PNG\r\n\x1a\nabc",
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out, None);
    assert!(h.perm.requests.lock().await.is_empty());

    // Text writes straight through fs/write_text_file.
    let text = "# notes\nhello\n";
    let dest =
        h.fs.deliver_media_file("notes.md", text.as_bytes(), CancellationToken::new())
            .await
            .unwrap()
            .expect("text delivers");
    assert!(dest.contains("/mused-media/notes-"), "{dest}");
    assert!(dest.ends_with(".md"), "{dest}");
    let writes = h.client_fs.writes.lock().await;
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].0, dest);
    assert_eq!(writes[0].1, text);
    assert!(h.term.creates.lock().await.is_empty());
}

#[tokio::test]
async fn deliver_terminal_only_echoes_base64_chunks_posix() {
    let bytes: Vec<u8> = (0..10_000u32).map(|i| (i * 17 % 241) as u8).collect();
    let h = harness(
        "/home/takea/project",
        false,
        true,
        "allow_once",
        0,
        format!("{}\n", bytes.len()),
    );
    let dest =
        h.fs.deliver_media_file("clip.mp4", &bytes, CancellationToken::new())
            .await
            .unwrap()
            .expect("echo route delivers");
    assert!(
        dest.starts_with("/home/takea/project/mused-media/clip-"),
        "{dest}"
    );
    assert!(h.client_fs.writes.lock().await.is_empty());

    // 10_000 bytes -> 13_336 base64 chars -> 3 echo chunks + 1 decode.
    let creates = h.term.creates.lock().await;
    assert_eq!(creates.len(), 4);
    assert!(creates.iter().all(|c| c.command == "sh"));
    let scripts: Vec<&str> = creates
        .iter()
        .map(|c| c.args.last().unwrap().as_str())
        .collect();
    assert!(scripts[0].contains("mkdir -p"), "{}", scripts[0]);
    assert!(scripts[0].contains("printf '%s'"), "{}", scripts[0]);
    assert!(scripts[1].contains(">>"), "{}", scripts[1]);
    assert!(scripts[2].contains(">>"), "{}", scripts[2]);
    for script in &scripts[..3] {
        assert!(script.len() <= 6_400, "echo chunk script too long");
    }
    assert!(scripts[3].contains("base64 -d"), "{}", scripts[3]);
    assert!(scripts[3].contains(&format!("'{dest}'")), "{}", scripts[3]);
}

#[tokio::test]
async fn deliver_decode_failure_cleans_up_parts_and_returns_none() {
    let h = harness(
        r"C:\Users\takea\project",
        true,
        true,
        "allow_once",
        1,
        "boom\n".to_string(),
    );
    let out =
        h.fs.deliver_media_file("photo.png", b"abc", CancellationToken::new())
            .await
            .unwrap();
    assert_eq!(out, None);
    // Decode attempt + cleanup command.
    let creates = h.term.creates.lock().await;
    assert_eq!(creates.len(), 2);
    let cleanup = creates[1].args.last().unwrap();
    assert!(cleanup.contains("Remove-Item"), "{cleanup}");
    assert!(cleanup.contains(".b64.part*"), "{cleanup}");
}

#[tokio::test]
async fn media_delivery_blocks_link_client_file_without_preview() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("solar panel.png");
    let bytes = png_bytes(64, 48);
    fs::write(&path, &bytes).unwrap();
    let h = harness(
        r"C:\Users\takea\quick-chats\abc",
        true,
        true,
        "allow_once",
        0,
        format!("{}\n", bytes.len()),
    );

    let blocks = media_delivery_blocks(
        Some(&h.fs),
        &path,
        "Solar panel 3D",
        "image/png",
        "image",
        CancellationToken::new(),
    )
    .await;

    // resource_link to the client copy + one-line note; NO inline image
    // preview alongside (the client renders the link full-res).
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].block_type, "resource_link");
    assert_eq!(blocks[0].mime_type.as_deref(), Some("image/png"));
    assert_eq!(blocks[0].size, Some(bytes.len() as u64));
    let uri = blocks[0].uri.as_deref().unwrap();
    assert!(
        uri.starts_with("file:///C:/Users/takea/quick-chats/abc/mused-media/solar%20panel-"),
        "{uri}"
    );
    assert!(uri.ends_with(".png"), "{uri}");
    assert_eq!(blocks[1].block_type, "text");
    assert!(
        blocks[1].text.contains("File penuh: C:/Users/takea/"),
        "{}",
        blocks[1].text
    );
    assert!(
        blocks[1].text.contains(&format!("({} bytes)", bytes.len())),
        "{}",
        blocks[1].text
    );
}

#[tokio::test]
async fn media_delivery_blocks_remote_failure_keeps_preview_and_explains() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("photo.png");
    fs::write(&path, png_bytes(64, 48)).unwrap();
    // fs write but no terminal: binary cannot travel.
    let h = harness(
        r"C:\Users\takea\project",
        true,
        false,
        "allow_once",
        0,
        String::new(),
    );

    let blocks = media_delivery_blocks(
        Some(&h.fs),
        &path,
        "photo.png",
        "image/png",
        "image",
        CancellationToken::new(),
    )
    .await;

    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].block_type, "image", "preview still inline");
    assert!(
        blocks[1].text.contains("allowTerminal"),
        "{}",
        blocks[1].text
    );
    assert!(
        blocks[1].text.contains(&path.display().to_string()),
        "{}",
        blocks[1].text
    );
}

#[tokio::test]
async fn media_delivery_blocks_without_remote_fs_is_preview_only() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("photo.png");
    fs::write(&path, png_bytes(64, 48)).unwrap();

    let blocks = media_delivery_blocks(
        None,
        &path,
        "photo.png",
        "image/png",
        "image",
        CancellationToken::new(),
    )
    .await;
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].block_type, "image");
}

#[tokio::test]
async fn attachment_delivery_links_client_copy() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("chart.png");
    let bytes = png_bytes(64, 48);
    fs::write(&path, &bytes).unwrap();
    let h = harness(
        r"C:\Users\takea\project",
        true,
        true,
        "allow_once",
        0,
        format!("{}\n", bytes.len()),
    );
    let resources = vec![json!({
        "remote_path": "workspace/chart.png",
        "downloaded": true,
        "local_path": path.display().to_string(),
        "name": "chart.png",
        "mime_type": "image/png",
        "kind": "image",
    })];

    let blocks = attachment_content_blocks_with_delivery(
        &resources,
        &std::collections::HashSet::new(),
        Some(&h.fs),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].block_type, "resource_link");
    assert!(
        blocks[0]
            .uri
            .as_deref()
            .is_some_and(|u| u.starts_with("file:///C:/Users/takea/project/mused-media/chart-")),
        "{:?}",
        blocks[0].uri
    );
}

#[test]
fn client_file_uri_windows_and_posix() {
    assert_eq!(
        client_file_uri("C:/Users/a b/quick chats/x #1.png"),
        "file:///C:/Users/a%20b/quick%20chats/x%20%231.png"
    );
    assert_eq!(
        client_file_uri(r"C:\Users\takea\project\mused-media\photo-abcd1234.png"),
        "file:///C:/Users/takea/project/mused-media/photo-abcd1234.png"
    );
    assert_eq!(
        client_file_uri("/home/a b/x.png"),
        "file:///home/a%20b/x.png"
    );
}

#[test]
fn preview_spends_the_budget_on_sharpness() {
    // Photo-like 1600x1200: gradients + sinusoidal detail + mild noise.
    // The old fixed ladder landed at 768px / ~45k wire chars; the
    // quality-search ladder must use (nearly) the whole budget.
    let mut state = 0xdead_beefu64;
    let mut noise = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        ((state >> 32) % 17) as i32 - 8
    };
    let img = image::RgbImage::from_fn(1600, 1200, |x, y| {
        let fx = x as f32 / 1600.0;
        let fy = y as f32 / 1200.0;
        let detail = ((x as f32 * 0.11).sin() * (y as f32 * 0.07).cos() * 28.0) as i32;
        let r = (60.0 + fx * 150.0 + detail as f32) as i32 + noise();
        let g = (90.0 + fy * 110.0 - detail as f32 * 0.6) as i32 + noise();
        let b = (180.0 - fx * 90.0 + fy * 40.0) as i32 + noise();
        image::Rgb([
            r.clamp(0, 255) as u8,
            g.clamp(0, 255) as u8,
            b.clamp(0, 255) as u8,
        ])
    });
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("photo.jpg");
    let mut bytes = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut bytes), image::ImageFormat::Jpeg)
        .unwrap();
    assert!(bytes.len() > 64 * 1024, "fixture must be oversize");
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block(&path, "photo.jpg", "image/jpeg", "image");
    assert_eq!(block.block_type, "image");
    let wire = serde_json::to_string(&block).unwrap();
    let wire_chars = wire.encode_utf16().count();
    assert!(
        wire_chars <= MAX_INLINE_BLOCK_JSON_CHARS,
        "serialized {wire_chars} exceeds budget"
    );
    assert!(
        wire_chars > 48_000,
        "budget mostly spent, got {wire_chars} wire chars"
    );
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(block.data.as_deref().unwrap())
        .unwrap();
    let preview = image::load_from_memory(&decoded).unwrap();
    assert!(
        preview.width() >= 768,
        "preview at least as sharp as the old ladder: {}px",
        preview.width()
    );
}

#[test]
fn preview_flat_text_image_uses_lossless_webp_at_full_step() {
    // Screenshot-like glyph rows: JPEG crushed this to 320px; lossless
    // WebP keeps the 1024px step inside the budget.
    let img = image::RgbImage::from_fn(1600, 1200, |x, y| {
        let row = y % 28;
        let col = x % 14;
        let glyph =
            (6..20).contains(&row) && (2..11).contains(&col) && ((x / 14 + y / 28) % 3 != 0);
        if glyph {
            image::Rgb([30, 30, 34])
        } else {
            image::Rgb([248, 248, 246])
        }
    });
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("shot.png");
    let mut bytes = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut Cursor::new(&mut bytes), image::ImageFormat::Png)
        .unwrap();
    assert!(bytes.len() > 64 * 1024, "fixture must be oversize");
    fs::write(&path, &bytes).unwrap();

    let block = media_content_block(&path, "shot.png", "image/png", "image");
    assert_eq!(block.block_type, "image");
    assert_eq!(block.mime_type.as_deref(), Some("image/webp"));
    let wire = serde_json::to_string(&block).unwrap();
    assert!(wire.encode_utf16().count() <= MAX_INLINE_BLOCK_JSON_CHARS);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(block.data.as_deref().unwrap())
        .unwrap();
    let preview = image::load_from_memory(&decoded).unwrap();
    assert_eq!(preview.width(), 1024);
}

// ---------------------------------------------------------------------------
// Plain-text VM workspace path mentions (model names the file, no link)
// ---------------------------------------------------------------------------

/// Backend whose VM contains exactly `files` (normalized remote path ->
/// bytes); any other download fails like a missing VM file.
struct PlainMockBackend {
    paths: MusedPaths,
    files: HashMap<String, Vec<u8>>,
    downloads: Mutex<Vec<String>>,
    /// Queued `fs.list` results per directory, popped in call order
    /// (baseline first, post-turn second). Unqueued directories list
    /// as empty.
    fs_list: Mutex<HashMap<String, VecDeque<Result<Value, String>>>>,
    fs_list_calls: Mutex<Vec<String>>,
    stream_events: Mutex<VecDeque<Value>>,
    cancel_on_dispatch: Mutex<Option<CancellationToken>>,
}

impl PlainMockBackend {
    fn new(tmp: &TempDir, files: &[(&str, &[u8])]) -> Arc<Self> {
        let mut env = std::collections::BTreeMap::new();
        env.insert(
            "MUSED_CONFIG_DIR".into(),
            tmp.path().join("cfg").display().to_string(),
        );
        env.insert(
            "MUSED_DATA_DIR".into(),
            tmp.path().join("data").display().to_string(),
        );
        Arc::new(Self {
            paths: resolve_paths(Some(&env)),
            files: files
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_vec()))
                .collect(),
            downloads: Mutex::new(Vec::new()),
            fs_list: Mutex::new(HashMap::new()),
            fs_list_calls: Mutex::new(Vec::new()),
            stream_events: Mutex::new(VecDeque::new()),
            cancel_on_dispatch: Mutex::new(None),
        })
    }

    async fn queue_fs_list(&self, dir: &str, results: Vec<Result<Value, String>>) {
        self.fs_list
            .lock()
            .await
            .insert(dir.to_string(), results.into());
    }

    /// One assistant text delta that references no file, then turn end
    /// — the live shape where only snapshot-diff can deliver.
    async fn queue_turn_text(&self, text: &str) {
        let mut events = self.stream_events.lock().await;
        events.push_back(json!({
            "seq": 1,
            "event_name": "delta.text",
            "payload": { "session_id": "muse-1", "message_id": "m1", "delta": text }
        }));
        events.push_back(json!({
            "seq": 2,
            "event_name": "delta.turn_done",
            "payload": { "session_id": "muse-1" }
        }));
    }
}

struct MockEventStream {
    events: VecDeque<Value>,
}

#[async_trait]
impl MuseEventStream for MockEventStream {
    async fn next_event(
        &mut self,
        _timeout: Duration,
    ) -> Result<SubscriptionNext<Value>, MusedError> {
        Ok(match self.events.pop_front() {
            Some(ev) => SubscriptionNext::Item(ev),
            None => SubscriptionNext::Eof,
        })
    }

    async fn close(&mut self) {}
}

#[async_trait]
impl MuseBackend for PlainMockBackend {
    async fn call_json(
        &self,
        method: &str,
        _path_params: Option<&HashMap<String, String>>,
        body: Option<&Value>,
        _query: Option<&[(String, String)]>,
        _on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<Value, MusedError> {
        match method {
            "fs.list" => {
                let dir = body
                    .and_then(|b| b.get("path"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                self.fs_list_calls.lock().await.push(dir.clone());
                match self
                    .fs_list
                    .lock()
                    .await
                    .get_mut(&dir)
                    .and_then(|queue| queue.pop_front())
                {
                    Some(Ok(value)) => Ok(value),
                    Some(Err(msg)) => Err(MusedError::Validation(msg)),
                    None => Ok(json!({ "entries": [] })),
                }
            }
            "chat.history" => Ok(json!({ "chat_events": [] })),
            _ => Ok(json!({ "ok": true })),
        }
    }

    async fn open_stream(
        &self,
        _method: &str,
        _body: Option<&Value>,
        _on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<(), MusedError> {
        if let Some(token) = self.cancel_on_dispatch.lock().await.take() {
            token.cancel();
        }
        Ok(())
    }

    async fn open_subscription(
        &self,
        _method: &str,
        _body: Option<&Value>,
        _on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<Box<dyn MuseEventStream>, MusedError> {
        let events = std::mem::take(&mut *self.stream_events.lock().await);
        if events.is_empty() {
            return Err(MusedError::Validation("no stream in mock".into()));
        }
        Ok(Box::new(MockEventStream { events }))
    }

    async fn download_raw(
        &self,
        remote_path: &str,
        dest: &Path,
        _max_bytes: Option<u64>,
    ) -> Result<u64, MusedError> {
        self.downloads.lock().await.push(remote_path.to_string());
        let data = self
            .files
            .get(remote_path)
            .ok_or_else(|| MusedError::Validation(format!("not found: {remote_path}")))?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, data)?;
        Ok(data.len() as u64)
    }

    async fn upload_file(
        &self,
        _local_path: &Path,
        _remote_path: Option<&str>,
    ) -> Result<Value, MusedError> {
        Ok(json!({ "ok": true }))
    }

    async fn upload_bytes(
        &self,
        _raw: &[u8],
        _filename: &str,
        _remote_path: Option<&str>,
    ) -> Result<Value, MusedError> {
        Ok(json!({ "ok": true }))
    }

    async fn fetch_usage(&self) -> Result<UsageInfo, MusedError> {
        Ok(UsageInfo {
            plan_name: None,
            subscription_type: None,
            tier: json!("test"),
            usage: UsageMetrics {
                state: None,
                percent_used: None,
                resets_at: None,
                resets_in: None,
                quota_status: None,
            },
            status_subtitle: None,
            usage_row_label: None,
            usage_row_value_label: None,
            topup: TopupInfo {
                label: None,
                value_label: None,
                balance: None,
                total: None,
                eligible: None,
            },
            agreement: None,
            raw: json!({}),
        })
    }

    async fn check_auth(&self) -> (bool, Option<String>) {
        (true, None)
    }

    async fn wake_vm(&self) -> Result<Value, MusedError> {
        Ok(json!({ "status": "ready" }))
    }

    async fn vm_id(&self) -> Option<String> {
        Some("vm-test".into())
    }

    async fn push_cwd(
        &self,
        _cwd: &Path,
        _store: &WorkspaceStateStore,
        _force: bool,
    ) -> Result<Value, MusedError> {
        Ok(json!({ "ok": true }))
    }

    async fn sync_skills(
        &self,
        _cwd: Option<&Path>,
        _names: Option<&[String]>,
    ) -> Result<Value, MusedError> {
        Ok(json!({ "ok": true }))
    }

    fn paths(&self) -> &MusedPaths {
        &self.paths
    }

    fn env(&self) -> Option<&EnvMap> {
        None
    }
}

fn text_of(blocks: &[ContentBlock]) -> String {
    blocks
        .iter()
        .filter(|b| b.is_text())
        .map(|b| b.text.as_str())
        .collect()
}

#[tokio::test]
async fn plain_backtick_mp4_mention_delivers_media_block() {
    let tmp = TempDir::new().unwrap();
    let video: &[u8] = b"\x00\x00\x00\x18ftypmp42fake-video-bytes";
    let backend = PlainMockBackend::new(&tmp, &[("workspace/mused-test.mp4", video)]);
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    // The exact live failure shape: prose + backticked VM path, no link.
    let mut blocks = filter
        .feed(
            "Video selesai dirakit: `~/workspace/mused-test.mp4` — silakan ditonton.",
            &dyn_backend,
        )
        .await;
    blocks.extend(filter.flush(&dyn_backend).await);

    let media: Vec<&ContentBlock> = blocks.iter().filter(|b| !b.is_text()).collect();
    assert_eq!(media.len(), 1, "one delivery block: {blocks:?}");
    assert_eq!(media[0].block_type, "resource");
    assert_eq!(
        media[0].resource.as_ref().unwrap()["mimeType"],
        json!("video/mp4")
    );
    let blob = media[0].resource.as_ref().unwrap()["blob"]
        .as_str()
        .unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(blob)
            .unwrap(),
        video
    );
    assert_eq!(
        text_of(&blocks),
        "Video selesai dirakit: `` — silakan ditonton."
    );
    assert_eq!(
        backend.downloads.lock().await.as_slice(),
        ["workspace/mused-test.mp4"]
    );
    assert!(filter
        .rendered_inline_paths
        .contains("workspace/mused-test.mp4"));
}

#[tokio::test]
async fn plain_mention_of_missing_file_keeps_text_verbatim() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(&tmp, &[]);
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    let text = "Hasilnya ada di ~/workspace/tidak-ada.mp4 ya, cek sendiri.";
    let mut blocks = filter.feed(text, &dyn_backend).await;
    blocks.extend(filter.flush(&dyn_backend).await);

    assert!(blocks.iter().all(|b| b.is_text()), "{blocks:?}");
    assert_eq!(text_of(&blocks), text, "no error note, text intact");
    assert_eq!(backend.downloads.lock().await.len(), 1);
    assert!(filter.rendered_inline_paths.is_empty());
}

#[tokio::test]
async fn repeated_plain_mention_delivers_once_then_stays_text() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(
        &tmp,
        &[(
            "workspace/clip.mp4",
            b"\x00\x00\x00\x18ftypmp42x".as_slice(),
        )],
    );
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    let mut blocks = filter
        .feed(
            "Jadi: ~/workspace/clip.mp4. Sekali lagi, file-nya ~/workspace/clip.mp4 itu.",
            &dyn_backend,
        )
        .await;
    blocks.extend(filter.flush(&dyn_backend).await);

    assert_eq!(
        blocks.iter().filter(|b| !b.is_text()).count(),
        1,
        "delivered once: {blocks:?}"
    );
    assert_eq!(
        text_of(&blocks),
        "Jadi: . Sekali lagi, file-nya ~/workspace/clip.mp4 itu."
    );
    assert_eq!(backend.downloads.lock().await.len(), 1);
}

#[tokio::test]
async fn plain_mention_traversal_is_rejected_without_download() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(&tmp, &[("secret.mp4", b"x".as_slice())]);
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    let text = "Jangan ambil ~/workspace/../secret.mp4 itu.";
    let mut blocks = filter.feed(text, &dyn_backend).await;
    blocks.extend(filter.flush(&dyn_backend).await);

    assert!(blocks.iter().all(|b| b.is_text()), "{blocks:?}");
    assert_eq!(text_of(&blocks), text);
    assert!(
        backend.downloads.lock().await.is_empty(),
        "traversal never reaches download"
    );
}

#[tokio::test]
async fn plain_mention_split_across_chunks_and_at_stream_end() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(
        &tmp,
        &[(
            "workspace/clip.mp4",
            b"\x00\x00\x00\x18ftypmp42x".as_slice(),
        )],
    );
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    // Chunk split inside the prefix and inside the extension, then the
    // message ends right at the path (flush must still deliver).
    let mut blocks = Vec::new();
    for chunk in ["Selesai: ~/work", "space/clip.mp", "4"] {
        blocks.extend(filter.feed(chunk, &dyn_backend).await);
    }
    assert_eq!(text_of(&blocks), "Selesai: ");
    blocks.extend(filter.flush(&dyn_backend).await);
    assert_eq!(
        blocks.iter().filter(|b| !b.is_text()).count(),
        1,
        "flush delivers the trailing mention: {blocks:?}"
    );
}

#[tokio::test]
async fn plain_mention_skips_code_fence_directory_and_url() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(
        &tmp,
        &[(
            "workspace/clip.mp4",
            b"\x00\x00\x00\x18ftypmp42x".as_slice(),
        )],
    );
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    let text = "Contoh:\n```\nffmpeg -i ~/workspace/clip.mp4 out.mp4\n```\n\
                Folder ~/workspace/videos dan https://example.com/workspace/clip.mp4 bukan lampiran.";
    let mut blocks = filter.feed(text, &dyn_backend).await;
    blocks.extend(filter.flush(&dyn_backend).await);

    assert!(blocks.iter().all(|b| b.is_text()), "{blocks:?}");
    assert_eq!(text_of(&blocks), text);
    assert!(backend.downloads.lock().await.is_empty());
}

#[tokio::test]
async fn plain_mention_prefix_variants_all_deliver() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(
        &tmp,
        &[
            ("workspace/a.mp4", b"\x00\x00\x00\x18ftypmp42a".as_slice()),
            ("workspace/b.mp4", b"\x00\x00\x00\x18ftypmp42b".as_slice()),
            ("workspace/c.mp4", b"\x00\x00\x00\x18ftypmp42c".as_slice()),
        ],
    );
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    let mut blocks = filter
        .feed(
            "sandbox://workspace/a.mp4, /home/hatch/workspace/b.mp4, dan workspace/c.mp4.",
            &dyn_backend,
        )
        .await;
    blocks.extend(filter.flush(&dyn_backend).await);

    assert_eq!(
        blocks.iter().filter(|b| !b.is_text()).count(),
        3,
        "{blocks:?}"
    );
    assert_eq!(text_of(&blocks), ", , dan .");
    assert_eq!(backend.downloads.lock().await.len(), 3);
}

#[tokio::test]
async fn plain_mention_after_markdown_link_same_file_stays_text() {
    let tmp = TempDir::new().unwrap();
    let backend = PlainMockBackend::new(
        &tmp,
        &[(
            "workspace/clip.mp4",
            b"\x00\x00\x00\x18ftypmp42x".as_slice(),
        )],
    );
    let dyn_backend = Arc::clone(&backend) as Arc<dyn MuseBackend>;
    let mut filter = VmImageStreamFilter::new(tmp.path().join("dl"));

    let mut blocks = filter
        .feed(
            "[clip](sandbox://workspace/clip.mp4) — path-nya ~/workspace/clip.mp4.",
            &dyn_backend,
        )
        .await;
    blocks.extend(filter.flush(&dyn_backend).await);

    assert_eq!(
        blocks.iter().filter(|b| !b.is_text()).count(),
        1,
        "only the explicit link delivers: {blocks:?}"
    );
    assert_eq!(text_of(&blocks), " — path-nya ~/workspace/clip.mp4.");
    assert_eq!(backend.downloads.lock().await.len(), 1);
}

// ---------------------------------------------------------------------------
// VM workspace snapshot-diff delivery (model references nothing at all)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockSink {
    updates: Mutex<Vec<SessionUpdate>>,
}

#[async_trait]
impl AcpClientSink for MockSink {
    async fn session_update(&self, _session_id: &str, update: SessionUpdate) {
        self.updates.lock().await.push(update);
    }

    fn permission_requester(&self) -> Option<Arc<dyn PermissionRequester>> {
        None
    }

    fn fs_requester(&self) -> Option<Arc<dyn ClientFsRequester>> {
        None
    }
}

impl MockSink {
    async fn blocks(&self) -> Vec<ContentBlock> {
        self.updates
            .lock()
            .await
            .iter()
            .filter_map(|update| match update {
                SessionUpdate::AgentMessageChunk { content } => Some(content.clone()),
                _ => None,
            })
            .collect()
    }
}

/// Run one full turn against the mock backend. `harness: Some` gives
/// the session a remote (client-side) workspace; `None` is a session
/// with no workspace bridge at all.
async fn run_snapshot_turn(
    tmp: &TempDir,
    backend: &Arc<PlainMockBackend>,
    harness: Option<&Harness>,
    cancel: CancellationToken,
) -> (TurnResult, Arc<MockSink>) {
    let sink = Arc::new(MockSink::default());
    let bridge =
        harness.map(|h| Arc::new(SessionMcpBridge::new(&[], Some(Arc::clone(&h.fs)), None)));
    let turn = run_muse_turn(
        Arc::clone(backend) as Arc<dyn MuseBackend>,
        Arc::clone(&sink) as Arc<dyn AcpClientSink>,
        Arc::new(PermissionGate::new(Some(AcpMode::Ask), None)),
        TurnParams {
            acp_session_id: "acp-1".into(),
            muse_session_id: "muse-1".into(),
            message: "rakit video hijau".into(),
            client_supports_prompt_suggestions: false,
            client_supports_subagents: false,
            download_dir: Some(tmp.path().join("dl")),
            egress_poll_interval: Duration::ZERO,
            history_poll_interval: Duration::from_millis(20),
            turn_timeout: Duration::from_secs(10),
            root_agent_id: None,
            after_stream_seq: 0,
            cwd: None,
            live_browser: None,
            mcp_bridge: bridge,
        },
        cancel,
        None,
    )
    .await
    .unwrap();
    (turn, sink)
}

fn remote_harness(payload_len: usize) -> Harness {
    harness(
        r"C:\Users\takea\quick-chats\abc",
        true,
        true,
        "allow_once",
        0,
        format!("{payload_len}\n"),
    )
}

#[tokio::test]
async fn snapshot_diff_delivers_unreferenced_new_and_changed_files() {
    // Live failure, 4x: the model assembled the video on the VM and
    // its reply carried no attachment, link, or even a path.
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let report = vec![b'r'; 6300];
    let poster = vec![b'p'; 6300];
    let backend = PlainMockBackend::new(
        &tmp,
        &[
            ("workspace/vid-hijau-r3.mp4", video.as_slice()),
            ("workspace/report.pdf", report.as_slice()),
            ("workspace/sessions/muse-1/poster.png", poster.as_slice()),
        ],
    );
    backend
        .queue_fs_list(
            "workspace",
            vec![
                Ok(json!({ "entries": [
                    { "name": "old.mp4", "type": "file", "size": 10 },
                    { "path": "sandbox://workspace/keep.txt", "type": "file", "size": 3 },
                    { "path": "workspace/report.pdf", "type": "file", "size": 5 },
                    { "name": "sessions", "is_dir": true }
                ]})),
                Ok(json!({ "entries": [
                    { "name": "old.mp4", "type": "file", "size": 10 },
                    { "path": "sandbox://workspace/keep.txt", "type": "file", "size": 3 },
                    { "path": "workspace/report.pdf", "type": "file", "size": 6300 },
                    { "name": "vid-hijau-r3.mp4", "type": "file", "size": 6300 },
                    { "name": ".hidden.mp4", "type": "file", "size": 6300 },
                    { "name": "run.py", "type": "file", "size": 6300 },
                    { "name": "zero.mp4", "type": "file", "size": 0 },
                    { "name": "sessions", "is_dir": true }
                ]})),
            ],
        )
        .await;
    // Scratch dir does not exist at baseline, created during the turn.
    backend
        .queue_fs_list(
            "workspace/sessions/muse-1",
            vec![
                Err("not found: workspace/sessions/muse-1".to_string()),
                Ok(json!({ "entries": [
                    { "name": "poster.png", "type": "file", "size": 6300 }
                ]})),
            ],
        )
        .await;
    backend.queue_turn_text("Video selesai dirakit.").await;
    let h = remote_harness(6300);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert!(
        turn.text.contains("Video selesai dirakit."),
        "{}",
        turn.text
    );
    // Sorted by path; unchanged, dotfile, script, and zero-byte files
    // never download.
    assert_eq!(
        *backend.downloads.lock().await,
        vec![
            "workspace/report.pdf",
            "workspace/sessions/muse-1/poster.png",
            "workspace/vid-hijau-r3.mp4",
        ]
    );
    let calls = backend.fs_list_calls.lock().await;
    assert_eq!(calls.iter().filter(|d| *d == "workspace").count(), 2);
    assert_eq!(
        calls
            .iter()
            .filter(|d| *d == "workspace/sessions/muse-1")
            .count(),
        2
    );
    drop(calls);

    let blocks = sink.blocks().await;
    let links: Vec<&ContentBlock> = blocks
        .iter()
        .filter(|b| b.block_type == "resource_link")
        .collect();
    assert_eq!(links.len(), 3, "one client link per file: {blocks:?}");
    let video_link = links
        .iter()
        .find(|b| {
            b.name
                .as_deref()
                .is_some_and(|n| n.starts_with("vid-hijau-r3-"))
        })
        .expect("video resource_link");
    assert_eq!(video_link.mime_type.as_deref(), Some("video/mp4"));
    assert_eq!(video_link.size, Some(6300));
    let uri = video_link.uri.as_deref().unwrap();
    assert!(
        uri.starts_with("file:///C:/Users/takea/quick-chats/abc/mused-media/vid-hijau-r3-")
            && uri.ends_with(".mp4"),
        "{uri}"
    );
    assert!(
        text_of(&blocks).contains("File penuh: C:/Users/takea/quick-chats/abc/mused-media/"),
        "{}",
        text_of(&blocks)
    );

    // Delivery really wrote the bytes to the client, byte-identical,
    // one permission prompt + one terminal decode per file.
    let writes = h.client_fs.writes.lock().await;
    assert_eq!(writes.len(), 3);
    for (idx, expected) in [&report, &poster, &video].iter().enumerate() {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&writes[idx].1)
            .unwrap();
        assert_eq!(&decoded, *expected, "delivered file {idx}");
    }
    drop(writes);
    assert_eq!(h.term.creates.lock().await.len(), 3);
    assert_eq!(h.perm.requests.lock().await.len(), 3);
    for path in [
        "workspace/report.pdf",
        "workspace/sessions/muse-1/poster.png",
        "workspace/vid-hijau-r3.mp4",
    ] {
        assert!(turn.rendered_inline_paths.contains(path), "{path}");
    }
}

#[tokio::test]
async fn snapshot_diff_unchanged_workspace_delivers_nothing() {
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let backend = PlainMockBackend::new(&tmp, &[("workspace/vid-hijau-r3.mp4", video.as_slice())]);
    let listing = json!({ "entries": [
        { "name": "vid-hijau-r3.mp4", "type": "file", "size": 6300 }
    ]});
    backend
        .queue_fs_list("workspace", vec![Ok(listing.clone()), Ok(listing)])
        .await;
    backend.queue_turn_text("Halo.").await;
    let h = remote_harness(6300);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert!(backend.downloads.lock().await.is_empty());
    let blocks = sink.blocks().await;
    assert!(
        blocks.iter().all(|b| b.is_text()),
        "no media blocks: {blocks:?}"
    );
    assert_eq!(h.perm.requests.lock().await.len(), 0);
}

#[tokio::test]
async fn snapshot_diff_cancelled_turn_delivers_nothing() {
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let backend = PlainMockBackend::new(&tmp, &[("workspace/vid-hijau-r3.mp4", video.as_slice())]);
    backend
        .queue_fs_list(
            "workspace",
            vec![
                Ok(json!({ "entries": [] })),
                Ok(json!({ "entries": [
                    { "name": "vid-hijau-r3.mp4", "type": "file", "size": 6300 }
                ]})),
            ],
        )
        .await;
    backend.queue_turn_text("Video selesai dirakit.").await;
    let cancel = CancellationToken::new();
    *backend.cancel_on_dispatch.lock().await = Some(cancel.clone());
    let h = remote_harness(6300);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), cancel).await;

    assert!(turn.cancelled);
    assert!(backend.downloads.lock().await.is_empty());
    // Baseline listed both dirs; the post-turn listing never ran.
    assert_eq!(backend.fs_list_calls.lock().await.len(), 2);
    let blocks = sink.blocks().await;
    assert!(
        blocks.iter().all(|b| b.block_type != "resource_link"),
        "{blocks:?}"
    );
}

#[tokio::test]
async fn snapshot_list_failure_keeps_turn_successful() {
    // Baseline listing fails outright: no trustworthy baseline, so no
    // diff and no spurious delivery of pre-existing files.
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let backend = PlainMockBackend::new(&tmp, &[("workspace/vid-hijau-r3.mp4", video.as_slice())]);
    for dir in ["workspace", "workspace/sessions/muse-1"] {
        backend
            .queue_fs_list(dir, vec![Err("gateway exploded".to_string())])
            .await;
    }
    backend.queue_turn_text("Video selesai dirakit.").await;
    let h = remote_harness(6300);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert!(
        turn.text.contains("Video selesai dirakit."),
        "{}",
        turn.text
    );
    assert!(backend.downloads.lock().await.is_empty());
    assert!(sink.blocks().await.iter().all(|b| b.is_text()));
}

#[tokio::test]
async fn snapshot_after_list_failure_keeps_turn_successful() {
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let backend = PlainMockBackend::new(&tmp, &[("workspace/vid-hijau-r3.mp4", video.as_slice())]);
    backend
        .queue_fs_list(
            "workspace",
            vec![
                Ok(json!({ "entries": [] })),
                Err("gateway exploded".to_string()),
            ],
        )
        .await;
    backend.queue_turn_text("Video selesai dirakit.").await;
    let h = remote_harness(6300);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert!(
        turn.text.contains("Video selesai dirakit."),
        "{}",
        turn.text
    );
    assert!(backend.downloads.lock().await.is_empty());
    assert!(sink.blocks().await.iter().all(|b| b.is_text()));
}

#[tokio::test]
async fn snapshot_diff_skips_file_already_delivered_inline() {
    // The reply does mention the path this time: inline delivery
    // handles it, and the snapshot must not deliver it a second time.
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let backend = PlainMockBackend::new(&tmp, &[("workspace/vid-hijau-r3.mp4", video.as_slice())]);
    backend
        .queue_fs_list(
            "workspace",
            vec![
                Ok(json!({ "entries": [] })),
                Ok(json!({ "entries": [
                    { "name": "vid-hijau-r3.mp4", "type": "file", "size": 6300 }
                ]})),
            ],
        )
        .await;
    backend
        .queue_turn_text("Selesai: `~/workspace/vid-hijau-r3.mp4`")
        .await;
    let h = remote_harness(6300);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert_eq!(
        *backend.downloads.lock().await,
        vec!["workspace/vid-hijau-r3.mp4"],
        "downloaded once, inline"
    );
    let blocks = sink.blocks().await;
    assert_eq!(
        blocks
            .iter()
            .filter(|b| b.block_type == "resource_link")
            .count(),
        1,
        "{blocks:?}"
    );
    assert_eq!(h.perm.requests.lock().await.len(), 1);
}

#[tokio::test]
async fn snapshot_diff_caps_at_five_files_sorted_by_name() {
    let tmp = TempDir::new().unwrap();
    let payload = vec![b'x'; 100];
    let names = [
        "g.mp4", "a.mp4", "f.mp4", "b.mp4", "e.mp4", "c.mp4", "d.mp4",
    ];
    let files: Vec<(String, &[u8])> = names
        .iter()
        .map(|name| (format!("workspace/{name}"), payload.as_slice()))
        .collect();
    let backend = PlainMockBackend::new(
        &tmp,
        &files
            .iter()
            .map(|(path, bytes)| (path.as_str(), *bytes))
            .collect::<Vec<_>>(),
    );
    let after_entries: Vec<Value> = names
        .iter()
        .map(|name| json!({ "name": name, "type": "file", "size": 100 }))
        .collect();
    backend
        .queue_fs_list(
            "workspace",
            vec![
                Ok(json!({ "entries": [] })),
                Ok(json!({ "entries": after_entries })),
            ],
        )
        .await;
    backend.queue_turn_text("Beres.").await;
    let h = remote_harness(100);

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, Some(&h), CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert_eq!(
        *backend.downloads.lock().await,
        vec![
            "workspace/a.mp4",
            "workspace/b.mp4",
            "workspace/c.mp4",
            "workspace/d.mp4",
            "workspace/e.mp4",
        ]
    );
    assert_eq!(
        sink.blocks()
            .await
            .iter()
            .filter(|b| b.block_type == "resource_link")
            .count(),
        5
    );
}

#[tokio::test]
async fn snapshot_diff_does_not_run_without_remote_workspace() {
    // No client-side workspace: no snapshot RPCs at all, so local
    // turns keep their exact old cost and behaviour.
    let tmp = TempDir::new().unwrap();
    let video = vec![b'v'; 6300];
    let backend = PlainMockBackend::new(&tmp, &[("workspace/vid-hijau-r3.mp4", video.as_slice())]);
    backend.queue_turn_text("Video selesai dirakit.").await;

    let (turn, sink) = run_snapshot_turn(&tmp, &backend, None, CancellationToken::new()).await;

    assert!(!turn.cancelled);
    assert!(backend.fs_list_calls.lock().await.is_empty());
    assert!(backend.downloads.lock().await.is_empty());
    assert!(sink.blocks().await.iter().all(|b| b.is_text()));
}
