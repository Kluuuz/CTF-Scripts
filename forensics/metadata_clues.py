#!/usr/bin/env python3
"""Report image metadata and common embedded-data clues without extracting them."""

import argparse
import hashlib
import re
import sys
import zlib
from pathlib import Path

from PIL import ExifTags, Image


BASE64_LIKE = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
ZIP_SIGNATURES = (
    (b"PK\x03\x04", "ZIP local-file header"),
    (b"PK\x05\x06", "ZIP end-of-central-directory record"),
    (b"PK\x07\x08", "ZIP data descriptor"),
)
STANDARD_PNG_CHUNKS = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM",
    b"sRGB", b"pHYs", b"bKGD", b"sBIT", b"hIST", b"iCCP", b"sPLT",
    b"tIME", b"eXIf", b"tEXt", b"zTXt", b"iTXt",
}


def searchable_text(value):
    if isinstance(value, str):
        return value.strip("\x00")
    if not isinstance(value, bytes):
        return None
    if value.startswith(b"ASCII\x00\x00\x00"):
        value = value[8:]
    decoded = value.decode("utf-8", errors="replace").strip("\x00")
    return decoded if decoded.isprintable() else None


def display_value(value):
    if isinstance(value, bytes):
        text = searchable_text(value)
        if text is None:
            return f"hex:{value.hex()}"
        value = text
    text = str(value).replace("\x00", "\\0")
    if len(text) > 1000:
        return text[:997] + "..."
    return text


def png_chunks(data):
    """Return PNG chunk details, decoded text fields, and the end-of-image offset."""
    if not data.startswith(PNG_SIGNATURE):
        return [], [], None

    chunks = []
    text_fields = []
    offset = len(PNG_SIGNATURE)
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        chunk_end = offset + 12 + length
        if chunk_end > len(data):
            break
        chunks.append((chunk_type, length))
        payload = data[offset + 8 : offset + 8 + length]
        if chunk_type == b"tEXt" and b"\x00" in payload:
            keyword, text = payload.split(b"\x00", 1)
            text_fields.append((keyword.decode("latin-1"), text.decode("latin-1")))
        elif chunk_type == b"zTXt" and b"\x00" in payload:
            keyword, compressed = payload.split(b"\x00", 1)
            try:
                text = zlib.decompress(compressed[1:]).decode("latin-1")
            except (IndexError, zlib.error) as error:
                text = f"[could not decode compressed text: {error}]"
            text_fields.append((keyword.decode("latin-1"), text))
        elif chunk_type == b"iTXt":
            keyword_end = payload.find(b"\x00")
            if keyword_end >= 0 and len(payload) >= keyword_end + 3:
                keyword = payload[:keyword_end].decode("latin-1")
                compressed_flag = payload[keyword_end + 1]
                language_end = payload.find(b"\x00", keyword_end + 3)
                if language_end >= 0:
                    translated_end = payload.find(b"\x00", language_end + 1)
                else:
                    translated_end = -1
                if translated_end >= 0:
                    text_start = translated_end + 1
                    text_bytes = payload[text_start:]
                    if compressed_flag:
                        try:
                            text_bytes = zlib.decompress(text_bytes)
                        except zlib.error as error:
                            text_bytes = f"[could not decode compressed text: {error}]".encode()
                    text_fields.append((keyword, text_bytes.decode("utf-8", errors="replace")))
        offset = chunk_end
        if chunk_type == b"IEND":
            return chunks, text_fields, offset
    return chunks, text_fields, None


def image_end_offset(data, image_format):
    if image_format == "PNG":
        return png_chunks(data)[2]
    if image_format == "JPEG":
        zip_offset = data.find(b"PK\x03\x04")
        limit = zip_offset if zip_offset >= 0 else len(data)
        end = data.rfind(b"\xff\xd9", 0, limit)
        return end + 2 if end >= 0 else None
    return None


def report(path):
    data = path.read_bytes()
    metadata_text = []
    print(f"\n== {path} ==")
    print(f"Size: {len(data)} bytes")
    print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")

    with Image.open(path) as image:
        print(f"Image: {image.format}, {image.width}x{image.height}, mode {image.mode}")
        image_format = image.format
        if image_format == "PNG":
            chunks, text_fields, png_end = png_chunks(data)
        else:
            chunks, text_fields, png_end = [], [], None

        info_items = [(key, value) for key, value in image.info.items() if key != "exif"]
        exif = image.getexif()
        exif_items = []
        for tag_id, value in exif.items():
            name = ExifTags.TAGS.get(tag_id, str(tag_id))
            exif_items.append((name, value))
        try:
            nested_exif = exif.get_ifd(ExifTags.IFD.Exif)
        except (AttributeError, KeyError, TypeError):
            nested_exif = {}
        for tag_id, value in nested_exif.items():
            name = ExifTags.TAGS.get(tag_id, str(tag_id))
            exif_items.append((name, value))

        info_keys = {key for key, _ in info_items}
        additional_text = [(key, value) for key, value in text_fields if key not in info_keys]
        if not info_items and not exif_items and not additional_text:
            print("Metadata: no readable fields found")
        else:
            print("Metadata fields:")
            for key, value in info_items:
                text = display_value(value)
                print(f"  {key}: {text}")
                searchable = searchable_text(value)
                if searchable is not None:
                    metadata_text.append((f"image info {key}", searchable))
            for key, value in exif_items:
                text = display_value(value)
                print(f"  EXIF {key}: {text}")
                searchable = searchable_text(value)
                if searchable is not None:
                    metadata_text.append((f"EXIF {key}", searchable))
            for key, text in additional_text:
                print(f"  {key}: {display_value(text)}")
                metadata_text.append((f"PNG {key}", text))

    if image_format == "PNG":
        unusual = [(kind, length) for kind, length in chunks if kind not in STANDARD_PNG_CHUNKS]
        if unusual:
            print("Non-standard PNG chunks:")
            for kind, length in unusual:
                print(f"  {kind.decode('ascii', errors='replace')}: {length} bytes")

    candidates = []
    for source, text in metadata_text:
        for match in BASE64_LIKE.finditer(text):
            candidate = match.group(0)
            if any(char in "0123456789+/_-=" for char in candidate):
                candidates.append((source, candidate))
    if candidates:
        print("Possible encoded-text leads (not decoded; may be fragments):")
        for source, candidate in dict.fromkeys(candidates):
            print(f"  {source}: {candidate}")

    end_offset = png_end if image_format == "PNG" else image_end_offset(data, image_format)
    if end_offset is not None and end_offset < len(data):
        print(f"Data after image end marker: {len(data) - end_offset} bytes")
    zip_hits = []
    for signature, label in ZIP_SIGNATURES:
        offset = data.find(signature)
        if offset >= 0:
            location = "after image end" if end_offset is not None and offset >= end_offset else "within image data"
            zip_hits.append((offset, label, location))
    if zip_hits:
        print("ZIP signatures:")
        for offset, label, location in sorted(zip_hits):
            print(f"  {label} at byte {offset} ({location})")


def main():
    parser = argparse.ArgumentParser(
        description="Show image metadata and simple clues such as encoded text and appended ZIP data."
    )
    parser.add_argument("images", nargs="+", type=Path, help="image file(s) to inspect")
    args = parser.parse_args()

    failed = False
    for path in args.images:
        try:
            report(path)
        except (OSError, ValueError) as error:
            print(f"Error reading {path}: {error}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
