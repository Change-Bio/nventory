#!/usr/bin/env python3
"""Bootstrap the `storage_location` resource category/template in eLabFTW and optionally import
a storage locations policy JSON so eLabFTW acts as the single source of truth.

Usage:
  ELABFTW_URL=https://elab.example.org ELABFTW_API_KEY=... python3 bootstrap_elab.py
  ELABFTW_URL=https://elab.example.org ELABFTW_API_KEY=... python3 bootstrap_elab.py \
    --import-json examples/storage_locations_policy.example.json
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.request
from pathlib import Path
from typing import Any

COSHH_CLASSES = [
    "flammable_liquid",
    "flammable_corrosive_organic",
    "oxidiser",
    "cmr_toxic_acid_sensitive",
    "corrosive_acid_organic",
    "corrosive_acid_inorganic",
    "corrosive_base",
    "trace_metals_irritants",
    "general_nonhaz",
    "cold_4_nonhaz",
    "cold_4_hazardous",
    "cold_20_nonhaz",
    "cold_20_dna",
    "cold_20_hazardous",
    "cold_80_strain",
    "compressed_gas",
    "transient_fume_hood",
    "waste_carboy",
    "offsite_nonhaz",
]

STORAGE_LOCATION_TEMPLATE_META: dict[str, Any] = {
    "elabftw": {
        "extra_fields_groups": [
            {"id": 1, "name": "1. Location Identity & AprilTag"},
            {"id": 2, "name": "2. COSHH & Storage Rules"},
        ]
    },
    "extra_fields": {
        "storage_unit_id": {
            "type": "number",
            "value": "",
            "group_id": 1,
            "position": 1,
            "required": False,
            "description": "Linked eLabFTW /storage_units/{id} numeric ID (optional)",
        },
        "full_path": {
            "type": "text",
            "value": "",
            "group_id": 1,
            "position": 2,
            "required": True,
            "description": "Full hierarchical location path (e.g. Main Lab > Flammables Cabinet > Top Shelf)",
        },
        "apriltag_id": {
            "type": "number",
            "value": "",
            "group_id": 1,
            "position": 3,
            "required": False,
            "description": "tag36h11 AprilTag ID mounted on this shelf/tub/cabinet",
        },
        "temperature": {
            "type": "select",
            "value": "RT",
            "options": ["RT", "4", "-20", "-80"],
            "group_id": 2,
            "position": 4,
            "required": True,
            "description": "Storage temperature band",
        },
        "allowed_classes": {
            "type": "select",
            "allow_multi_values": True,
            "value": [],
            "options": COSHH_CLASSES,
            "group_id": 2,
            "position": 5,
            "required": False,
            "description": "COSHH / hazard classes allowed on this shelf",
        },
        "forbidden_classes": {
            "type": "select",
            "allow_multi_values": True,
            "value": [],
            "options": COSHH_CLASSES,
            "group_id": 2,
            "position": 6,
            "required": False,
            "description": "COSHH / hazard classes explicitly forbidden on this shelf",
        },
        "atex_spark_safe": {
            "type": "checkbox",
            "value": "",
            "group_id": 2,
            "position": 7,
            "required": False,
            "description": "ATEX / spark-safe rated for flammables",
        },
        "locked": {
            "type": "checkbox",
            "value": "",
            "group_id": 2,
            "position": 8,
            "required": False,
            "description": "Locked cabinet / restricted access",
        },
        "secondary_containment": {
            "type": "checkbox",
            "value": "",
            "group_id": 2,
            "position": 9,
            "required": False,
            "description": "Bunded tray or secondary containment tub present",
        },
    },
}


def make_requester(base_url: str, api_key: str):
    base = base_url.rstrip("/")
    if not base.endswith("/api/v2"):
        base += "/api/v2"

    def req(method: str, path: str, body: Any = None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": api_key}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        with urllib.request.urlopen(r, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, dict(resp.headers), (json.loads(raw) if raw.strip() else None)

    return req


def main() -> int:
    parser = argparse.ArgumentParser(description="Create storage_location template in eLabFTW.")
    parser.add_argument("--elab-url", default=os.environ.get("INVENTORY_ELAB_URL") or os.environ.get("ELABFTW_URL") or "")
    parser.add_argument("--api-key", default=os.environ.get("INVENTORY_ELAB_API_KEY") or os.environ.get("ELABFTW_API_KEY") or "")
    parser.add_argument("--import-json", type=Path, help="Optional storage_locations_policy JSON file to import as items.")
    args = parser.parse_args()

    if not args.elab_url or not args.api_key:
        parser.error("Provide --elab-url / ELABFTW_URL and --api-key / ELABFTW_API_KEY.")

    req = make_requester(args.elab_url, args.api_key.strip())
    _, _, me = req("GET", "/users/me")
    team_id = int(me.get("team") or 1)
    _, _, cats = req("GET", f"/teams/{team_id}/resources_categories")
    _, _, types = req("GET", "/items_types")

    cat_id = next((int(c["id"]) for c in cats if str(c.get("title") or "").strip().lower() == "storage_location"), None)
    tpl_id = next((int(t["id"]) for t in types if str(t.get("title") or "").strip().lower() == "storage_location_template"), None)

    if tpl_id is None:
        _, hdrs, _ = req("POST", "/items_types", {"title": "storage_location_template"})
        tpl_id = int((hdrs.get("Location") or hdrs.get("location") or "").rstrip("/").split("/")[-1])
        print(f"Created items_type storage_location_template (id={tpl_id})")
    else:
        print(f"Found existing storage_location_template (id={tpl_id})")

    if cat_id is None:
        _, hdrs, _ = req("POST", f"/teams/{team_id}/resources_categories", {})
        cat_id = int((hdrs.get("Location") or hdrs.get("location") or "").rstrip("/").split("/")[-1])
        req("PATCH", f"/teams/{team_id}/resources_categories/{cat_id}", {"title": "storage_location", "color": "16a085"})
        print(f"Created resources_category storage_location (id={cat_id})")
    else:
        print(f"Found existing storage_location category (id={cat_id})")

    req("PATCH", f"/items_types/{tpl_id}", {
        "category": cat_id,
        "color": "16a085",
        "metadata": json.dumps(STORAGE_LOCATION_TEMPLATE_META),
    })

    if args.import_json:
        policy = json.loads(args.import_json.read_text())
        leaves = [u for u in policy.get("units", []) if u.get("apriltag_id") is not None]
        for u in leaves:
            tag_id = int(u["apriltag_id"])
            meta = json.loads(json.dumps(STORAGE_LOCATION_TEMPLATE_META))
            ef = meta["extra_fields"]
            ef["storage_unit_id"]["value"] = str(u["id"])
            ef["full_path"]["value"] = str(u["full_path"])
            ef["apriltag_id"]["value"] = str(tag_id)
            ef["temperature"]["value"] = str(u.get("temperature") or "RT")
            ef["allowed_classes"]["value"] = list(u.get("allowed_classes") or [])
            ef["forbidden_classes"]["value"] = list(u.get("forbidden_classes") or [])
            ef["atex_spark_safe"]["value"] = "on" if u.get("atex_spark_safe") else ""
            ef["locked"]["value"] = "on" if u.get("locked") else ""
            ef["secondary_containment"]["value"] = "on" if u.get("secondary_containment") else ""

            _, hdrs, _ = req("POST", "/items", {"template": tpl_id})
            iid = int((hdrs.get("Location") or hdrs.get("location") or "").rstrip("/").split("/")[-1])
            req("PATCH", f"/items/{iid}", {
                "title": f"LOC-{tag_id:03d} — {u['name']}",
                "category": cat_id,
                "metadata": json.dumps(meta),
            })
        print(f"Imported {len(leaves)} storage_location items into eLabFTW.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
