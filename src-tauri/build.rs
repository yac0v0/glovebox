use std::path::Path;

/// The committed icons (icons/icon.png + icons/icon.ico) are the
/// source of truth. Some distribution channels cannot carry binary
/// files (the GitHub snapshot push used for this repo is UTF-8 only),
/// which left Windows CI without icons/icon.ico and tauri-build
/// failed embedding the resource. If an icon is missing, materialize
/// the same placeholder deterministically before tauri-build runs;
/// existing files are never overwritten.
fn main() {
    ensure_icons();
    tauri_build::build()
}

fn ensure_icons() {
    let dir = Path::new("icons");
    let png = dir.join("icon.png");
    let ico = dir.join("icon.ico");
    println!("cargo:rerun-if-changed=icons/icon.png");
    println!("cargo:rerun-if-changed=icons/icon.ico");
    if png.exists() && ico.exists() {
        return;
    }
    let _ = std::fs::create_dir_all(dir);
    if !png.exists() {
        let _ = std::fs::write(&png, placeholder_png(512));
    }
    if !ico.exists() {
        let _ = std::fs::write(&ico, placeholder_ico(&[16, 24, 32, 48, 64, 128, 256]));
    }
}

/// Dark frame, blue core -- same placeholder the CI used to draw.
fn pixel(x: u32, y: u32, size: u32) -> [u8; 4] {
    let edge = (size / 16).max(1);
    if x < edge || y < edge || x >= size - edge || y >= size - edge {
        [22, 27, 34, 255]
    } else {
        [88, 166, 255, 255]
    }
}

/// Minimal PNG encoder: RGBA, stored (uncompressed) deflate blocks.
fn placeholder_png(size: u32) -> Vec<u8> {
    let mut raw = Vec::with_capacity((size * (size * 4 + 1)) as usize);
    for y in 0..size {
        raw.push(0u8); // filter: none
        for x in 0..size {
            raw.extend_from_slice(&pixel(x, y, size));
        }
    }
    let mut idat = vec![0x78, 0x01]; // zlib header, stored blocks
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(block) = chunks.next() {
        idat.push(if chunks.peek().is_none() { 1 } else { 0 });
        let len = block.len() as u16;
        idat.extend_from_slice(&len.to_le_bytes());
        idat.extend_from_slice(&(!len).to_le_bytes());
        idat.extend_from_slice(block);
    }
    idat.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &idat);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = kind.to_vec();
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// ICO container with PNG-compressed entries (Vista+ / tauri-build).
fn placeholder_ico(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| placeholder_png(s)).collect();
    let mut ico = Vec::new();
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    ico.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (i, &size) in sizes.iter().enumerate() {
        let dim = if size >= 256 { 0u8 } else { size as u8 };
        ico.push(dim); // width (0 = 256)
        ico.push(dim); // height
        ico.push(0); // palette colors
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // color planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        ico.extend_from_slice(&(images[i].len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += images[i].len() as u32;
    }
    for image in &images {
        ico.extend_from_slice(image);
    }
    ico
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}
