use std::path::Path;

use image::{ExtendedColorType, GenericImageView, ImageReader, codecs::webp::WebPEncoder};

use crate::offers::{MAX_CHAT_IMAGE_PIXELS, MAX_CHAT_PREVIEW_BYTES};

const PREVIEW_SIDE: u32 = 320;

pub(crate) struct ImagePreview {
    pub(crate) media_type: &'static str,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) fn media_type_for_name(name: &str) -> &'static str {
    match Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

pub(crate) fn extension_for_media_type(media_type: &str) -> &'static str {
    match media_type {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        _ => "bin",
    }
}

pub(crate) fn image_preview(path: &Path) -> Option<ImagePreview> {
    let media_type = media_type_for_name(path.file_name()?.to_str()?);
    if !matches!(
        media_type,
        "image/jpeg" | "image/png" | "image/gif" | "image/webp"
    ) {
        return None;
    }

    let reader = ImageReader::open(path).ok()?.with_guessed_format().ok()?;
    let (width, height) = reader.into_dimensions().ok()?;
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_CHAT_IMAGE_PIXELS {
        return None;
    }

    let image = ImageReader::open(path)
        .ok()?
        .with_guessed_format()
        .ok()?
        .decode()
        .ok()?;
    let (width, height) = image.dimensions();
    let mut thumbnail = image.thumbnail(PREVIEW_SIDE, PREVIEW_SIDE);

    loop {
        let rgba = thumbnail.to_rgba8();
        let mut bytes = Vec::new();
        WebPEncoder::new_lossless(&mut bytes)
            .encode(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                ExtendedColorType::Rgba8,
            )
            .ok()?;
        if bytes.len() <= MAX_CHAT_PREVIEW_BYTES {
            return Some(ImagePreview {
                media_type,
                width,
                height,
                bytes,
            });
        }

        let next_width = thumbnail.width() * 4 / 5;
        let next_height = thumbnail.height() * 4 / 5;
        if next_width == 0 || next_height == 0 {
            return None;
        }
        thumbnail = thumbnail.resize_exact(
            next_width,
            next_height,
            image::imageops::FilterType::Lanczos3,
        );
    }
}
