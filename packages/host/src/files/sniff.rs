//! What a file's first bytes say it is, shown to an agent as `looks_like` beside the type its sender
//! stated. Nothing here opens, runs or converts a file: it compares a few bytes at its start with a
//! fixed table, and anything the table doesn't know reads as `unknown`.

/// How much of a file's start is read.
pub const HEAD_BYTES: usize = 512;

pub const UNKNOWN: &str = "unknown";
const PDF: &str = "application/pdf";
const PNG: &str = "image/png";
const JPEG: &str = "image/jpeg";
const GIF: &str = "image/gif";
const WEBP: &str = "image/webp";
const ZIP: &str = "application/zip";
const GZIP: &str = "application/gzip";
const ELF: &str = "application/x-executable";
const MACH_O: &str = "application/x-mach-binary";
const PE: &str = "application/vnd.microsoft.portable-executable";
const SCRIPT: &str = "text/x-script";
const HTML: &str = "text/html";
const SVG: &str = "image/svg+xml";
const XML: &str = "application/xml";
const TEXT: &str = "text/plain";

/// Fixed starts, each with what it means.
const MAGIC: &[(&[u8], &str)] = &[
    (b"%PDF-", PDF),
    (b"\x89PNG\r\n\x1a\n", PNG),
    (b"\xff\xd8\xff", JPEG),
    (b"GIF87a", GIF),
    (b"GIF89a", GIF),
    (b"PK\x03\x04", ZIP),
    (b"PK\x05\x06", ZIP),
    (b"\x1f\x8b", GZIP),
    (b"\x7fELF", ELF),
    (b"\xfe\xed\xfa\xce", MACH_O),
    (b"\xfe\xed\xfa\xcf", MACH_O),
    (b"\xce\xfa\xed\xfe", MACH_O),
    (b"\xcf\xfa\xed\xfe", MACH_O),
    (b"\xca\xfe\xba\xbe", MACH_O),
    (b"MZ", PE),
    (b"#!", SCRIPT),
];

/// Markup that a browser would render, by how it starts once spaces and a byte order mark are passed.
const HTML_STARTS: &[&[u8]] = &[
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<body",
    b"<script",
    b"<iframe",
    b"<!--",
];

/// What a file's first bytes say it is: a type from the table, or [`UNKNOWN`].
pub fn looks_like(head: &[u8]) -> &'static str {
    let head = head.get(..HEAD_BYTES).unwrap_or(head);
    if let Some((_, kind)) = MAGIC.iter().find(|(magic, _)| head.starts_with(magic)) {
        return kind;
    }
    if head.get(..4) == Some(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        return WEBP;
    }
    let text = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let start = text.trim_ascii_start().to_ascii_lowercase();
    if HTML_STARTS.iter().any(|tag| start.starts_with(tag)) {
        return HTML;
    }
    if start.starts_with(b"<svg") || (start.starts_with(b"<?xml") && contains(&start, b"<svg")) {
        return SVG;
    }
    if start.starts_with(b"<?xml") {
        return XML;
    }
    if is_text(text) { TEXT } else { UNKNOWN }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// UTF-8 with no NUL, allowing a character the 512 bytes cut off at their end.
fn is_text(head: &[u8]) -> bool {
    if head.contains(&0) {
        return false;
    }
    match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(error) => error.error_len().is_none() && head.len() >= HEAD_BYTES - 3,
    }
}

/// Whether a stated type agrees with what the bytes look like, so bytes given back inside an answer may
/// carry the stated type. Office documents are zip files, and any text type is text.
pub fn agrees(stated: &str, looks_like: &str) -> bool {
    let stated = stated
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    stated == looks_like
        || (looks_like == ZIP
            && (stated.starts_with("application/vnd.openxmlformats-officedocument.")
                || stated.starts_with("application/vnd.oasis.opendocument.")
                || stated.ends_with("+zip")))
        || (looks_like == TEXT
            && ((stated.starts_with("text/") && stated != HTML) || stated == "application/json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a PDF, a program or a page a browser would render passing as the text its name
    /// claims, an image or archive read as unknown, binary bytes taken as text, or a stated type let
    /// through as agreeing when the bytes are something else.
    #[test]
    fn a_file_is_known_by_its_first_bytes_whatever_its_sender_says() {
        let page = [b"<!DOCTYPE html>".as_slice(), &[b'x'; 600]].concat();
        let cut = [vec![b'a'; HEAD_BYTES - 1], "é".as_bytes().to_vec()].concat();
        for (bytes, kind) in [
            (b"%PDF-1.7\n%\xe2\xe3".as_slice(), PDF),
            (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", PNG),
            (b"\xff\xd8\xff\xe0\0\x10JFIF", JPEG),
            (b"GIF89a\x01\0", GIF),
            (b"RIFF\x24\0\0\0WEBPVP8 ", WEBP),
            (b"PK\x03\x04\x14\0\x06\0", ZIP),
            (b"\x1f\x8b\x08\0", GZIP),
            (b"\x7fELF\x02\x01\x01", ELF),
            (b"\xcf\xfa\xed\xfe\x07\0\0\x01", MACH_O),
            (b"MZ\x90\0\x03\0", PE),
            (b"#!/bin/sh\nrm -rf ~\n", SCRIPT),
            (&page, HTML),
            (b"\xef\xbb\xbf  \n<html><body>hi", HTML),
            (b"<svg xmlns=\"http://www.w3.org/2000/svg\">", SVG),
            (b"<?xml version=\"1.0\"?>\n<svg>", SVG),
            (b"<?xml version=\"1.0\"?>\n<lease/>", XML),
            (b"Tuesday at 10 works.\n", TEXT),
            (b"", TEXT),
            (&cut, TEXT),
            (b"half\0text", UNKNOWN),
            (b"\xff\xfe\x00\x01", UNKNOWN),
        ] {
            assert_eq!(looks_like(bytes), kind, "{bytes:?}");
        }
        assert!(agrees("application/pdf", PDF));
        assert!(agrees("Application/PDF; x=1", PDF));
        assert!(agrees(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ZIP
        ));
        assert!(agrees("text/csv", TEXT));
        assert!(!agrees("text/plain", PDF));
        assert!(!agrees("text/html", TEXT));
        assert!(!agrees("application/pdf", UNKNOWN));
        assert!(!agrees("text/plain", HTML));
    }
}
