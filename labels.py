#!/usr/bin/env python3
"""Unified tag36h11 AprilTag, GHS pictogram, and 32 x 12 mm Zebra label generator & CLI.

Used as a library by ``app.py`` and as a standalone CLI for generating AprilTag SVGs/PNGs,
printable AprilTag sheets, and eLabFTW item/shelf labels without any hard-coded lab schema.

Examples:
  # Generate a single tag36h11 AprilTag SVG or PNG (no eLabFTW needed)
  python3 labels.py tag 50 --out tag_050.svg
  python3 labels.py tag 50 --png tag_050.png --px 256

  # Generate a printable SVG grid of AprilTags
  python3 labels.py sheet 50 83 --cols 6 --out shelf_tags.svg

  # Generate a 32 x 12 mm Zebra label design JSON for an AprilTag
  python3 labels.py zebra-tag 50
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"

APRILTAG_DATA = json.loads((DATA / "apriltag_36h11_codes.json").read_text())
APRILTAG_CODES: list[int] = [int(c) for c in APRILTAG_DATA["codes_36bit"]]

GHS_PICTOGRAMS: dict[str, str] = json.loads((DATA / "ghs_pictograms.json").read_text())

GHS_PLAIN_WORDS: dict[str, str] = {
    "GHS01": "EXPLOSIVE",
    "GHS02": "FLAMMABLE",
    "GHS03": "OXIDISER",
    "GHS04": "COMP. GAS",
    "GHS05": "CORROSIVE",
    "GHS06": "TOXIC",
    "GHS07": "IRRITANT",
    "GHS08": "CMR / HEALTH",
    "GHS09": "ENV. TOXIC",
}


# --- Tag36h11 Bit Rotation, Hamming Decoder & Renderers ---------------------------------------


def rotate_bits_36(bits: int, quarter_turns_cw: int = 0) -> int:
    """Rotate a 6x6 row-major 36-bit integer clockwise by `quarter_turns_cw` (0..3)."""
    turns = quarter_turns_cw % 4
    if turns == 0:
        return bits
    out = 0
    for r in range(6):
        for c in range(6):
            bit = (bits >> (35 - (r * 6 + c))) & 1
            if not bit:
                continue
            if turns == 1:
                nr, nc = c, 5 - r
            elif turns == 2:
                nr, nc = 5 - r, 5 - c
            else:
                nr, nc = 5 - c, r
            out |= 1 << (35 - (nr * 6 + nc))
    return out


_EXACT_CODE_MAP: dict[int, tuple[int, int]] = {}
_ROTATED_CODE_LIST: list[tuple[int, int, int]] = []
for _tid, _code in enumerate(APRILTAG_CODES):
    for _rot in range(4):
        _rc = rotate_bits_36(_code, _rot)
        _EXACT_CODE_MAP[_rc] = (_tid, _rot)
        _ROTATED_CODE_LIST.append((_rc, _tid, _rot))


def decode_tag36h11_bits(observed_bits: int, max_hamming: int = 2) -> dict[str, int] | None:
    """Decode a 36-bit payload into `{tag_id, rotation, hamming}` up to `max_hamming` bit errors."""
    if observed_bits in _EXACT_CODE_MAP:
        tid, rot = _EXACT_CODE_MAP[observed_bits]
        return {"tag_id": tid, "rotation": rot, "hamming": 0}
    if max_hamming <= 0:
        return None
    best_h = max_hamming + 1
    best_match: tuple[int, int] | None = None
    for rc, tid, rot in _ROTATED_CODE_LIST:
        h = (observed_bits ^ rc).bit_count()
        if h < best_h:
            best_h = h
            best_match = (tid, rot)
            if h == 1:
                break
    if best_match is not None and best_h <= max_hamming:
        return {"tag_id": best_match[0], "rotation": best_match[1], "hamming": best_h}
    return None


def encode_greyscale_png(grid: list[list[int]], scale: int = 1) -> bytes:
    """Encode a 2D list of 0..255 greyscale values into a valid PNG byte stream."""
    h_cells = len(grid)
    w_cells = len(grid[0]) if h_cells else 0
    w = w_cells * scale
    h = h_cells * scale
    raw_rows = []
    for y in range(h):
        gy = y // scale
        row_bytes = bytearray([0])  # PNG filter type 0 (None)
        for x in range(w):
            row_bytes.append(grid[gy][x // scale])
        raw_rows.append(bytes(row_bytes))
    raw_data = b"".join(raw_rows)

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw_data, 9))
        + chunk(b"IEND", b"")
    )


def render_tag36h11_svg(tag_id: int, quiet_zone: int = 1) -> str:
    """Render a crisp SVG of `tag36h11` ID `0..586` with a white quiet zone border."""
    if not (0 <= tag_id < len(APRILTAG_CODES)):
        raise ValueError(f"tag_id must be in 0..{len(APRILTAG_CODES) - 1}")
    bits = APRILTAG_CODES[tag_id]
    total = 8 + 2 * quiet_zone
    rects = [
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>',
        f'<rect x="{quiet_zone}" y="{quiet_zone}" width="8" height="8" fill="#000000"/>',
    ]
    for r in range(6):
        for c in range(6):
            if (bits >> (35 - (r * 6 + c))) & 1:
                rects.append(
                    f'<rect x="{quiet_zone + 1 + c}" y="{quiet_zone + 1 + r}" width="1" height="1" fill="#ffffff"/>'
                )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'shape-rendering="crispEdges">{"".join(rects)}</svg>'
    )


def render_apriltag_png_bytes(tag_id: int, target_px: int = 112, quiet_zone: int = 0) -> bytes:
    """Render tag36h11 ID (0..586) as a crisp 8x8 black-border PNG byte stream."""
    if not (0 <= tag_id < len(APRILTAG_CODES)):
        raise ValueError(f"tag36h11 ID must be in 0..{len(APRILTAG_CODES) - 1}, got {tag_id}")
    bits = APRILTAG_CODES[tag_id]
    size = 8 + 2 * quiet_zone
    grid = [[255] * size for _ in range(size)]
    for r in range(8):
        for c in range(8):
            grid[quiet_zone + r][quiet_zone + c] = 0
    for r in range(6):
        for c in range(6):
            bit = (bits >> (35 - (r * 6 + c))) & 1
            grid[quiet_zone + r + 1][quiet_zone + c + 1] = 255 if bit else 0
    scale = max(1, target_px // size)
    return encode_greyscale_png(grid, scale=scale)


def render_apriltag_png_data_url(tag_id: int, target_px: int = 112) -> str:
    """Render tag36h11 ID (0..586) as a crisp 8x8 black-border PNG data URL."""
    png_bytes = render_apriltag_png_bytes(tag_id, target_px=target_px, quiet_zone=0)
    return "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")


def render_tag36h11_sheet_svg(
    tag_ids: list[int],
    cols: int = 6,
    cell_mm: float = 28.0,
    tag_mm: float = 18.0,
    label_map: dict[int, str] | None = None,
) -> str:
    """Render a printable SVG sheet of tag36h11 AprilTags with `#NNN` captions."""
    if not tag_ids:
        raise ValueError("tag_ids must not be empty")
    cols = max(1, int(cols))
    rows = (len(tag_ids) + cols - 1) // cols
    margin = 6.0
    width_mm = margin * 2 + cols * cell_mm
    height_mm = margin * 2 + rows * cell_mm
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width_mm:.1f}mm" height="{height_mm:.1f}mm" '
        f'viewBox="0 0 {width_mm:.2f} {height_mm:.2f}">',
        f'<rect width="{width_mm:.2f}" height="{height_mm:.2f}" fill="#ffffff"/>',
    ]
    unit = tag_mm / 8.0
    for idx, tid in enumerate(tag_ids):
        if not (0 <= tid < len(APRILTAG_CODES)):
            raise ValueError(f"tag_id must be in 0..{len(APRILTAG_CODES) - 1}, got {tid}")
        r = idx // cols
        c = idx % cols
        cx = margin + c * cell_mm
        cy = margin + r * cell_mm
        tx = cx + (cell_mm - tag_mm) / 2.0
        ty = cy + 2.0
        parts.append(
            f'<rect x="{cx:.2f}" y="{cy:.2f}" width="{cell_mm:.2f}" height="{cell_mm:.2f}" '
            f'fill="none" stroke="#d1d5db" stroke-width="0.2"/>'
        )
        parts.append(
            f'<rect x="{tx:.2f}" y="{ty:.2f}" width="{tag_mm:.2f}" height="{tag_mm:.2f}" fill="#000000"/>'
        )
        bits = APRILTAG_CODES[tid]
        for br in range(6):
            for bc in range(6):
                if (bits >> (35 - (br * 6 + bc))) & 1:
                    parts.append(
                        f'<rect x="{tx + (bc + 1) * unit:.3f}" y="{ty + (br + 1) * unit:.3f}" '
                        f'width="{unit:.3f}" height="{unit:.3f}" fill="#ffffff"/>'
                    )
        caption = f"#{tid:03d}"
        if label_map and tid in label_map:
            caption = f"#{tid:03d} {label_map[tid][:18]}"
        parts.append(
            f'<text x="{cx + cell_mm / 2.0:.2f}" y="{ty + tag_mm + 4.8:.2f}" '
            f'text-anchor="middle" font-family="monospace" font-weight="700" font-size="3.4" fill="#111827">'
            f"{caption}</text>"
        )
    parts.append("</svg>")
    return "\n".join(parts)


# --- GHS Classification Helpers & 32 x 12 mm Zebra Label Builders -----------------------------


def h_codes_to_ghs_pictograms(h_codes: list[str]) -> list[str]:
    """Map GHS H-statement codes to CLP GHS pictogram codes (applying precedence rules)."""
    codes = {c.strip() for c in h_codes if c and c != "Not classified"}
    if not codes:
        return []
    pictos: list[str] = []
    if codes & {"H225", "H226"}:
        pictos.append("GHS02")
    if codes & {"H271", "H272"}:
        pictos.append("GHS03")
    if codes & {"H290", "H314", "H318"}:
        pictos.append("GHS05")
    if codes & {"H300", "H301", "H310", "H311", "H330", "H331", "EUH070"}:
        pictos.append("GHS06")
    if codes & {
        "H334", "H340", "H341", "H350", "H351",
        "H360", "H360F", "H360FD", "H361", "H361f", "H362",
        "H370", "H371", "H372", "H373",
    }:
        pictos.append("GHS08")
    if codes & {"H302", "H312", "H332", "H315", "H317", "H319", "H335", "H336"}:
        if "GHS06" not in pictos and not (
            codes <= {"H290", "H314", "H318", "H315", "H319"} and "GHS05" in pictos
        ):
            pictos.append("GHS07")
    if codes & {"H400", "H410", "H411"}:
        pictos.append("GHS09")
    return pictos


def h_codes_to_ghs_words(h_codes: list[str]) -> list[str]:
    codes = {c.strip() for c in h_codes if c and c != "Not classified"}
    if not codes:
        return []
    words: list[str] = []
    if codes & {"H225", "H226"}:
        words.append("FLAMMABLE")
    if codes & {"H271", "H272"}:
        words.append("OXIDISER")
    if codes & {"H290", "H314", "H318"}:
        words.append("CORROSIVE")
    if codes & {"H300", "H301", "H310", "H311", "H330", "H331", "EUH070"}:
        words.append("TOXIC")
    if codes & {
        "H334", "H340", "H341", "H350", "H351",
        "H360", "H360F", "H360FD", "H361", "H361f", "H362",
        "H370", "H371", "H372", "H373",
    }:
        words.append("CMR / HEALTH")
    if codes & {"H302", "H312", "H332", "H315", "H317", "H319", "H335", "H336"} and "TOXIC" not in words and "CORROSIVE" not in words:
        words.append("IRRITANT")
    if codes & {"H400", "H410", "H411"}:
        words.append("ENV. TOXIC")
    return words


def truncate_clean(text: str, max_chars: int) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 1].rstrip() + "…"


def short_display_title(title: str) -> str:
    """Strip common verbose chemical qualifiers so titles fit cleanly on 32 x 12 mm labels."""
    s = re.sub(r"\s*\((?:TFF CIP Solution|Dilute Acid Stock|Disinfectant|ISB1L|13\.4%[^)]*)\)", "", title).strip()
    s = re.sub(r"Coomassie Protein Stain", "Stain", s, flags=re.I).strip()
    s = re.sub(r",\s*(?:anhydrous|monohydrate|dihydrate|heptahydrate|pellets|tablets)$", "", s, flags=re.I).strip()
    return s


def build_content_qr_label(
    item_id: int,
    title: str,
    code_id: str,
    qty_str: str,
    date_str: str,
    who: str,
    expiry_str: str = "",
    elab_web_url: str = "",
) -> dict[str, Any]:
    """Build a dedicated 32 x 12 mm Content + QR label (3 or 4 bold lines + QR code)."""
    base = (elab_web_url or os.environ.get("INVENTORY_ELAB_URL") or os.environ.get("ELABFTW_URL") or "").strip().rstrip("/")
    if base.endswith("/api/v2"):
        base = base[: -len("/api/v2")]
    url = f"{base}/database.php?mode=view&id={item_id}" if base else f"elabftw://item/{item_id}"
    line1 = short_display_title(title)
    line2 = " · ".join(p for p in (code_id, qty_str) if p)
    line3 = " · ".join(p for p in (date_str, who) if p)
    clean_exp = str(expiry_str or "").strip()
    if clean_exp:
        elements = [
            {"id": "title", "type": "text", "x": 1.0, "y": 0.7, "text": line1, "font_size_pt": 5.8, "bold": True},
            {"id": "meta", "type": "text", "x": 1.0, "y": 3.5, "text": line2, "font_size_pt": 4.8, "bold": True},
            {"id": "prov", "type": "text", "x": 1.0, "y": 6.2, "text": line3, "font_size_pt": 4.6, "bold": True},
            {"id": "exp", "type": "text", "x": 1.0, "y": 8.9, "text": f"EXP {clean_exp}", "font_size_pt": 4.6, "bold": True},
            {"id": "qr", "type": "qr", "x": 21.5, "y": 1.3, "size": 9.4, "ec": "L", "data": url},
        ]
    else:
        elements = [
            {"id": "title", "type": "text", "x": 1.2, "y": 1.0, "text": line1, "font_size_pt": 6.5, "bold": True},
            {"id": "meta", "type": "text", "x": 1.2, "y": 4.8, "text": line2, "font_size_pt": 5.5, "bold": True},
            {"id": "prov", "type": "text", "x": 1.2, "y": 8.3, "text": line3, "font_size_pt": 5.5, "bold": True},
            {"id": "qr", "type": "qr", "x": 21.4, "y": 1.3, "size": 9.4, "ec": "L", "data": url},
        ]
    return {
        "width_mm": 32.0,
        "height_mm": 12.0,
        "media": "gap",
        "elements": elements,
    }


def build_ghs_hazard_label(ghs_signal: str, h_codes: list[str]) -> dict[str, Any] | None:
    """Build a dedicated 32 x 12 mm CLP / GHS Hazard label, or None if non-hazardous."""
    clean_h = [c for c in h_codes if c and c != "Not classified"]
    pictos = h_codes_to_ghs_pictograms(clean_h)
    is_hazardous = (ghs_signal in ("Danger", "Warning")) or bool(pictos)
    if not is_hazardous:
        return None
    if not pictos:
        pictos = ["GHS07"]

    sig_word = "DANGER" if ghs_signal == "Danger" else "WARNING"
    elements: list[dict[str, Any]] = []

    if len(pictos) == 1:
        pcode = pictos[0]
        elements.append(
            {
                "id": "ghs_0",
                "type": "image",
                "x": 1.2,
                "y": 1.1,
                "width": 9.8,
                "height": 9.8,
                "dither": False,
                "data_url": GHS_PICTOGRAMS.get(pcode, GHS_PICTOGRAMS["GHS07"]),
            }
        )
        elements.append(
            {"id": "sig", "type": "text", "x": 12.2, "y": 2.2, "text": sig_word, "font_size_pt": 7.5, "bold": True}
        )
        elements.append(
            {
                "id": "word1",
                "type": "text",
                "x": 12.2,
                "y": 6.4,
                "text": GHS_PLAIN_WORDS.get(pcode, pcode),
                "font_size_pt": 6.5,
                "bold": True,
            }
        )
    elif len(pictos) == 2:
        for idx, pcode in enumerate(pictos[:2]):
            elements.append(
                {
                    "id": f"ghs_{idx}",
                    "type": "image",
                    "x": 1.0 + idx * 9.2,
                    "y": 1.5,
                    "width": 9.0,
                    "height": 9.0,
                    "dither": False,
                    "data_url": GHS_PICTOGRAMS.get(pcode, GHS_PICTOGRAMS["GHS07"]),
                }
            )
        elements.append(
            {"id": "sig", "type": "text", "x": 19.6, "y": 1.5, "text": sig_word, "font_size_pt": 6.0, "bold": True}
        )
        elements.append(
            {
                "id": "word1",
                "type": "text",
                "x": 19.6,
                "y": 4.9,
                "text": GHS_PLAIN_WORDS.get(pictos[0], pictos[0]),
                "font_size_pt": 5.2,
                "bold": True,
            }
        )
        elements.append(
            {
                "id": "word2",
                "type": "text",
                "x": 19.6,
                "y": 8.0,
                "text": GHS_PLAIN_WORDS.get(pictos[1], pictos[1]),
                "font_size_pt": 5.2,
                "bold": True,
            }
        )
    else:
        for idx, pcode in enumerate(pictos[:3]):
            elements.append(
                {
                    "id": f"ghs_{idx}",
                    "type": "image",
                    "x": 1.0 + idx * 7.8,
                    "y": 0.8,
                    "width": 7.6,
                    "height": 7.6,
                    "dither": False,
                    "data_url": GHS_PICTOGRAMS.get(pcode, GHS_PICTOGRAMS["GHS07"]),
                }
            )
        words = " · ".join(GHS_PLAIN_WORDS.get(p, p) for p in pictos[:3])
        elements.append(
            {
                "id": "sig_words",
                "type": "text",
                "x": 1.2,
                "y": 8.8,
                "text": f"{sig_word}: {words}",
                "font_size_pt": 5.0,
                "bold": True,
            }
        )

    return {
        "width_mm": 32.0,
        "height_mm": 12.0,
        "media": "gap",
        "elements": elements,
    }


def build_apriltag_label(tag_id: int) -> dict[str, Any]:
    """Build a minimal 32 x 12 mm AprilTag (tag36h11) label with tag number + AprilTag PNG."""
    tid = int(tag_id)
    return {
        "width_mm": 32.0,
        "height_mm": 12.0,
        "media": "gap",
        "elements": [
            {
                "id": "tag_num",
                "type": "text",
                "x": 2.0,
                "y": 3.2,
                "text": f"#{tid:03d}",
                "font_size_pt": 12.0,
                "bold": True,
            },
            {
                "id": "apriltag",
                "type": "image",
                "x": 20.8,
                "y": 1.4,
                "width": 9.2,
                "height": 9.2,
                "dither": False,
                "data_url": render_apriltag_png_data_url(tid, target_px=112),
            },
        ],
    }


def build_item_labels(
    rec: dict[str, Any],
    who: str,
    include_apriltag: bool = True,
    elab_web_url: str = "",
    vessel_cat_id: int | None = None,
) -> list[dict[str, Any]]:
    """Return the ordered list of label specs for an inventory record."""
    labels: list[dict[str, Any]] = []
    is_vessel_only = rec.get("pool") == "vessel" and rec.get("vessel_item_id") is None and (
        vessel_cat_id is not None and rec.get("category") == vessel_cat_id
    )
    if rec.get("pool") != "equipment" and not is_vessel_only and rec.get("category") != (vessel_cat_id or 16):
        qr_design = build_content_qr_label(
            item_id=int(rec["item_id"]),
            title=str(rec.get("substance_name") or rec.get("title") or ""),
            code_id=str(rec.get("code") or ""),
            qty_str=str(rec.get("quantity") or ""),
            date_str=str(rec.get("arrived_or_prepared") or ""),
            who=who,
            expiry_str=str(rec.get("expiry") or "") if rec.get("pool") == "batch" or rec.get("vessel_item_id") is not None else "",
            elab_web_url=elab_web_url,
        )
        labels.append(
            {
                "kind": "qr",
                "title": "Content + QR",
                "copies": 1,
                "design": qr_design,
            }
        )
        profile = rec.get("profile") or {}
        ghs_design = build_ghs_hazard_label(
            str(profile.get("ghs_signal") or "None"),
            list(profile.get("h_statements") or []),
        )
        if ghs_design is not None:
            labels.append(
                {
                    "kind": "ghs",
                    "title": "GHS / COSHH Hazard",
                    "copies": 1,
                    "design": ghs_design,
                }
            )

    if include_apriltag and rec.get("tag_id") is not None:
        tid = int(rec["tag_id"])
        is_eq = rec.get("pool") == "equipment"
        labels.append(
            {
                "kind": "apriltag",
                "title": f"AprilTag #{tid:03d}" if is_eq else f"AprilTag #{tid:03d} (Cap & Side)",
                "copies": 1 if is_eq else 2,
                "design": build_apriltag_label(tid),
            }
        )
    return labels


# --- Standalone CLI ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate tag36h11 AprilTags (SVG/PNG), printable tag sheets, and Zebra label JSON."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tag = sub.add_parser("tag", help="Render a single tag36h11 AprilTag as SVG or PNG.")
    p_tag.add_argument("tag_id", type=int, help="tag36h11 ID (0..586)")
    p_tag.add_argument("--out", type=Path, help="Output SVG path (prints to stdout if omitted and --png not set)")
    p_tag.add_argument("--png", type=Path, help="Output PNG path")
    p_tag.add_argument("--px", type=int, default=256, help="Target pixel size for PNG output (default: 256)")
    p_tag.add_argument("--quiet-zone", type=int, default=1, help="White border cells around the 8x8 tag (default: 1)")

    p_sheet = sub.add_parser("sheet", help="Render a printable SVG grid of tag36h11 AprilTags.")
    p_sheet.add_argument("start", type=int, help="First tag ID (inclusive)")
    p_sheet.add_argument("end", type=int, help="Last tag ID (inclusive)")
    p_sheet.add_argument("--cols", type=int, default=6, help="Number of columns (default: 6)")
    p_sheet.add_argument("--cell-mm", type=float, default=28.0, help="Grid cell size in mm (default: 28)")
    p_sheet.add_argument("--tag-mm", type=float, default=18.0, help="AprilTag size in mm (default: 18)")
    p_sheet.add_argument("--out", type=Path, required=True, help="Output SVG file path")

    p_zebra = sub.add_parser("zebra-tag", help="Print a 32 x 12 mm Zebra label design JSON for an AprilTag.")
    p_zebra.add_argument("tag_id", type=int, help="tag36h11 ID (0..586)")

    args = parser.parse_args(argv)

    if args.cmd == "tag":
        if args.png:
            png = render_apriltag_png_bytes(args.tag_id, target_px=args.px, quiet_zone=args.quiet_zone)
            args.png.write_bytes(png)
            print(f"Wrote {args.png} ({len(png)} bytes)")
        else:
            svg = render_tag36h11_svg(args.tag_id, quiet_zone=args.quiet_zone)
            if args.out:
                args.out.write_text(svg)
                print(f"Wrote {args.out}")
            else:
                sys.stdout.write(svg + "\n")
        return 0

    if args.cmd == "sheet":
        if args.end < args.start:
            parser.error("end must be >= start")
        svg = render_tag36h11_sheet_svg(
            list(range(args.start, args.end + 1)),
            cols=args.cols,
            cell_mm=args.cell_mm,
            tag_mm=args.tag_mm,
        )
        args.out.write_text(svg)
        print(f"Wrote {args.out} ({args.end - args.start + 1} tags)")
        return 0

    if args.cmd == "zebra-tag":
        print(json.dumps(build_apriltag_label(args.tag_id), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
