//! Regression tests: generated media must reach ACP clients as native
//! content blocks (image/audio/resource), not as markdown pointing at a
//! path on the agent host that a remote client cannot open.

use std::fs;
use std::io::Cursor;

use base64::Engine as _;
use mused_acp::protocol::ContentBlock;
use mused_acp::streaming::{
    media_content_block, media_content_block_with_cap, MAX_INLINE_BLOCK_JSON_CHARS,
};
use serde_json::json;
use tempfile::TempDir;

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
