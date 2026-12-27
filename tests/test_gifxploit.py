"""Tests for gifxploit's core extraction and decoding helpers.

These avoid OCR (no tesseract binary needed) and build their own GIF/PNG
fixtures so the suite is deterministic and offline.
"""
import os
import sys

from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gifxploit as gx  # noqa: E402


def _encode_lsb_png(path, message: bytes):
    """Write a 1-row RGB PNG whose channel LSBs carry `message` MSB-first."""
    bits = []
    for byte in message:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    # 3 channels per pixel; pad with zero bits to fill the last pixel
    while len(bits) % 3 != 0:
        bits.append(0)
    width = len(bits) // 3
    img = Image.new("RGB", (width, 1))
    for p in range(width):
        px = tuple(bits[3 * p + k] for k in range(3))
        img.putpixel((p, 0), px)
    img.save(path)


def test_lsb_roundtrip(tmp_path):
    frame_dir = tmp_path / "frames"
    frame_dir.mkdir()
    message = b"FLAG{lsb_across_frames}"
    _encode_lsb_png(str(frame_dir / "frame_000.png"), message)
    payload = gx.lsb_extract_frames(str(frame_dir))
    assert payload.startswith(message)


def test_lsb_orders_frames(tmp_path):
    frame_dir = tmp_path / "frames"
    frame_dir.mkdir()
    # The tool concatenates every channel LSB across frames into one bitstream,
    # so each frame must carry whole bytes that also fill its pixels exactly
    # (24 bits = 3 bytes = 8 RGB pixels) for the bytes to line up across frames.
    _encode_lsb_png(str(frame_dir / "frame_000.png"), b"ABC")
    _encode_lsb_png(str(frame_dir / "frame_001.png"), b"DEF")
    payload = gx.lsb_extract_frames(str(frame_dir))
    assert payload.startswith(b"ABCDEF")


def test_try_xor_is_reversible():
    data = b"hello world"
    outputs = gx.try_xor(data)
    # xor with 0x00 is identity and must be present
    assert data in outputs
    # xor with 0x42 then again returns the original
    once = bytes(b ^ 0x42 for b in data)
    assert bytes(b ^ 0x42 for b in once) == data


def test_auto_decode_recovers_ascii():
    decoded = gx.auto_decode(b"readable text")
    assert "readable text" in decoded


def test_search_flag_matches_pattern():
    text = "noise\nhere is CTF{found_it} in a line\nmore noise"
    flags = gx.search_flag(text, r"CTF\{.*?\}")
    assert flags == ["CTF{found_it}"]


def test_search_flag_empty_pattern_returns_nothing():
    assert gx.search_flag("CTF{x}", None) == []


def test_read_global_color_table(tmp_path):
    gif_path = tmp_path / "pal.gif"
    img = Image.new("P", (4, 4))
    palette = []
    for i in range(256):
        palette += [i, (i * 2) % 256, (i * 3) % 256]
    img.putpalette(palette)
    img.save(str(gif_path))
    with open(gif_path, "rb") as fp:
        colors = gx.read_global_color_table(fp, str(tmp_path / "gct.txt"))
    assert len(colors) > 0
    # GIF color-table sizes are always a power of two
    assert (len(colors) & (len(colors) - 1)) == 0


def test_extract_frames_counts_frames(tmp_path):
    gif_path = tmp_path / "anim.gif"
    f0 = Image.new("RGB", (8, 8), (255, 0, 0))
    f1 = Image.new("RGB", (8, 8), (0, 255, 0))
    f0.save(str(gif_path), save_all=True, append_images=[f1], duration=100, loop=0)
    out_dir = tmp_path / "frames"
    n = gx.extract_frames(str(gif_path), str(out_dir))
    assert n == 2
    pngs = [f for f in os.listdir(out_dir) if f.endswith(".png")]
    assert len(pngs) == 2
