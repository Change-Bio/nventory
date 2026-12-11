"""Offline tests for nventory:
  - Cloudflare Access gate security invariants
  - tag36h11 4-rotation & Hamming error-correction decoding
  - Client-side JavaScript computer-vision detector across rotations and tilts
  - Spatial scene evaluation (shelf tags, multi-tub proximity, peer consensus, COSHH alerts)
  - Target bottle search & AR highlighting
  - Live eLabFTW inventory resolution (vessels -> batches, chemicals, equipment) & write-back actions

Run with `uv run --with-requirements requirements.txt test_app.py`.
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

TEAM = "https://lab.cloudflareaccess.com"
AUD = "test-inventory-aud"
ROOT = Path(__file__).parent


def load(env: dict[str, str]):
    for k in (
        "INVENTORY_ACCESS_TEAM_DOMAIN",
        "INVENTORY_ACCESS_AUD",
        "INVENTORY_DEV_EMAIL",
        "INVENTORY_ELAB_API_KEY",
        "ELABFTW_API_KEY",
        "INVENTORY_LITELLM_API_KEY",
        "INVENTORY_LITELLM_URL",
        "INVENTORY_LITELLM_MODEL",
        "INVENTORY_LITELLM_ID_TOKEN",
        "INVENTORY_LITELLM_REASONING_EFFORT",
        "INVENTORY_ARCHIVE_DIR",
        "INVENTORY_ARCHIVE_BUCKET",
        "INVENTORY_PRINTER_URL",
        "INVENTORY_PRINTER_CF_CLIENT_ID",
        "INVENTORY_PRINTER_CF_CLIENT_SECRET",
        "K_SERVICE",
    ):
        os.environ.pop(k, None)
    os.environ.update(env)
    sys.modules.pop("app", None)
    return importlib.import_module("app")


def client(mod):
    from starlette.testclient import TestClient

    return TestClient(mod.app)


def test_unconfigured_gate_refuses_everything():
    mod = load({})
    c = client(mod)
    assert c.get("/livez").json() == {"ok": True, "access_enforced": False}
    assert c.get("/").status_code == 403
    assert c.get("/api/bootstrap").status_code == 403
    assert c.post("/api/evaluate-scene", json={"detections": []}).status_code == 403


def test_dev_email_is_ignored_on_cloud_run():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "K_SERVICE": "nventory"})
    assert client(mod).get("/api/me").status_code == 403


def test_gate_checks_signature_audience_and_issuer():
    mod = load({"INVENTORY_ACCESS_TEAM_DOMAIN": TEAM, "INVENTORY_ACCESS_AUD": AUD})
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    class Stub:
        def get_signing_key_from_jwt(self, token):
            return type("K", (), {"key": key.public_key()})()

    mod._jwks = Stub()
    now = int(time.time())

    def tok(signer=key, **over):
        claims = {"email": "User@example.org", "aud": AUD, "iss": TEAM, "iat": now, "exp": now + 60} | over
        return jwt.encode(claims, signer, algorithm="RS256")

    c = client(mod)
    h = lambda t: {"cf-access-jwt-assertion": t}
    assert c.get("/api/me", headers=h(tok())).json()["email"] == "user@example.org"
    assert c.get("/api/me").status_code == 403
    assert c.get("/api/me", headers=h(tok(signer=other))).status_code == 403
    assert c.get("/api/me", headers=h(tok(aud="other"))).status_code == 403
    assert c.get("/api/me", headers=h(tok(iss="https://evil.cloudflareaccess.com"))).status_code == 403
    assert c.get("/api/me", headers=h(tok(exp=now - 10))).status_code == 403
    assert c.get("/api/me", headers=h(tok(email=None))).status_code == 403


def test_tag36h11_rotations_and_hamming_decoder():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    c = client(mod)

    for tid in (1, 58, 100, 300, 301, 586):
        orig = mod.APRILTAG_CODES[tid]
        for rot in range(4):
            rotated = mod.rotate_bits_36(orig, rot)
            exact = mod.decode_tag36h11_bits(rotated, max_hamming=0)
            assert exact == {"tag_id": tid, "rotation": rot, "hamming": 0}

            # Flip 2 bits to simulate specular glare on a bottle
            corrupted = rotated ^ (1 << 5) ^ (1 << 27)
            recovered = mod.decode_tag36h11_bits(corrupted, max_hamming=2)
            assert recovered == {"tag_id": tid, "rotation": rot, "hamming": 2}

    res = c.post("/api/decode-bits", json={"bits": mod.rotate_bits_36(mod.APRILTAG_CODES[301], 2)}).json()
    assert res["matched"] is True and res["tag_id"] == 301 and res["rotation"] == 2
    assert "InstantBlue" in res["info"]["title"]

    svg_resp = c.get("/api/tag/300.svg")
    assert svg_resp.status_code == 200 and "<svg" in svg_resp.text


def test_js_cv_detector_finds_rotated_and_tilted_tags():
    if not shutil.which("node"):
        return
    script = """
    const fs = require("fs");
    const { Tag36h11Detector, split36, rotatePair36 } = require("./static/apriltag_detector.js");
    const codes = JSON.parse(fs.readFileSync("./data/apriltag_36h11_codes.json", "utf8")).codes_36bit;
    const det = new Tag36h11Detector(codes);

    const W = 640, H = 480;
    const rgba = new Uint8ClampedArray(W * H * 4);
    for (let i = 0; i < W * H * 4; i += 4) {
      rgba[i] = 215; rgba[i+1] = 215; rgba[i+2] = 215; rgba[i+3] = 255;
    }

    function drawTiltedTag(tagId, cx, cy, sizePx, angleDeg, rotTurns) {
      const [hi0, lo0] = split36(codes[tagId]);
      const [hi, lo] = rotatePair36(hi0, lo0, rotTurns || 0);
      const rad = angleDeg * Math.PI / 180;
      const cos = Math.cos(rad), sin = Math.sin(rad);
      const half = sizePx * 0.7;
      for (let y = Math.floor(cy - half * 1.5); y <= Math.ceil(cy + half * 1.5); y++) {
        for (let x = Math.floor(cx - half * 1.5); x <= Math.ceil(cx + half * 1.5); x++) {
          if (x < 0 || x >= W || y < 0 || y >= H) continue;
          const dx = x - cx, dy = y - cy;
          const u = ((dx * cos + dy * sin) / sizePx + 0.5) * 8;
          const v = ((-dx * sin + dy * cos) / sizePx + 0.5) * 8;
          if (u >= -1.2 && u < 9.2 && v >= -1.2 && v < 9.2) {
            let val = 255;
            if (u >= 0 && u < 8 && v >= 0 && v < 8) {
              const r = Math.floor(v), c = Math.floor(u);
              val = 12;
              if (r >= 1 && r <= 6 && c >= 1 && c <= 6) {
                const idx = (r - 1) * 6 + (c - 1);
                const bit = idx < 18 ? ((hi >>> (17 - idx)) & 1) : ((lo >>> (35 - idx)) & 1);
                if (bit) val = 255;
              }
            }
            const p = (y * W + x) * 4;
            rgba[p] = val; rgba[p+1] = val; rgba[p+2] = val;
          }
        }
      }
    }

    drawTiltedTag(58, 120, 360, 72, 0, 0);
    drawTiltedTag(300, 290, 200, 84, 16, 1);
    drawTiltedTag(301, 490, 210, 84, -24, 3);

    const found = det.detect({ data: rgba, width: W, height: H });
    if (found.length !== 3) process.exit(1);
    if (found[0].tag_id !== 58 || found[1].tag_id !== 300 || found[2].tag_id !== 301) process.exit(2);
    if (found[1].rotation !== 1 || found[2].rotation !== 3) process.exit(3);
    """
    subprocess.run(["node", "-e", script], cwd=str(ROOT), check=True)


def test_explicit_shelf_tag_detects_in_place_and_misplaced_bottles():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    c = client(mod)

    # Tag #58 = Reagent Shelf A (RT, general_nonhaz)
    # Tag #300 = BCH-001 Ammonium chloride (belongs on Reagent Shelf A -> in_place)
    # Tag #301 = BCH-002 InstantBlue Stain (belongs in +4 °C Fridge > Cold Hazardous Tub -> wrong_place!)
    ev = c.post(
        "/api/evaluate-scene",
        json={
            "detections": [
                {"tag_id": 58, "cx": 0.15, "cy": 0.80},
                {"tag_id": 300, "cx": 0.45, "cy": 0.50},
                {"tag_id": 301, "cx": 0.78, "cy": 0.50},
            ]
        },
    ).json()

    assert ev["scene_context"]["method"] == "shelf_tag"
    assert ev["scene_context"]["storage_id"] == 21
    assert ev["misplaced_count"] == 1

    by_tag = {b["tag_id"]: b for b in ev["bottles"]}
    assert by_tag[300]["status"] == "in_place"
    assert by_tag[300]["is_misplaced"] is False

    assert by_tag[301]["status"] == "wrong_place"
    assert by_tag[301]["is_misplaced"] is True
    assert by_tag[301]["coshh_violation"] is True
    assert by_tag[301]["expected_storage_id"] == 28
    assert any("requires 4 °C" in r for r in by_tag[301]["reasons"])


def test_peer_bottle_consensus_infers_shelf_without_shelf_tag():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    c = client(mod)

    # No shelf tag in frame!
    # Tag #300 (Ammonium chloride, Shelf A #21) + Tag #302 (D-Glucose, Shelf A #21) + Tag #301 (InstantBlue, +4 °C #28)
    ev = c.post(
        "/api/evaluate-scene",
        json={
            "detections": [
                {"tag_id": 300, "cx": 0.25, "cy": 0.55},
                {"tag_id": 302, "cx": 0.50, "cy": 0.55},
                {"tag_id": 301, "cx": 0.75, "cy": 0.55},
            ]
        },
    ).json()

    assert ev["scene_context"]["method"] == "peer_consensus"
    assert ev["scene_context"]["storage_id"] == 21
    assert ev["misplaced_count"] == 1
    by_tag = {b["tag_id"]: b for b in ev["bottles"]}
    assert by_tag[300]["status"] == "in_place"
    assert by_tag[302]["status"] == "in_place"
    assert by_tag[301]["status"] == "wrong_place"


def test_multi_tub_2d_proximity_and_acid_base_coshh_alert():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    c = client(mod)

    # Case 1: Acid (#304 H2SO4) and Base (#305 NH4OH) sitting together in Tub 6 (#57 Corrosive Bases)
    ev_bad = c.post(
        "/api/evaluate-scene",
        json={
            "detections": [
                {"tag_id": 57, "cx": 0.20, "cy": 0.80},
                {"tag_id": 305, "cx": 0.45, "cy": 0.50},
                {"tag_id": 304, "cx": 0.75, "cy": 0.50},
            ]
        },
    ).json()
    by_tag = {b["tag_id"]: b for b in ev_bad["bottles"]}
    assert by_tag[305]["status"] == "in_place"
    assert by_tag[304]["status"] == "wrong_place"
    assert by_tag[304]["coshh_violation"] is True
    assert any("Acid + Base" in a["title"] for a in ev_bad["co_location_alerts"])

    # Case 2: Both Tub 5 (#56 Inorganic Acids at left x=0.2) and Tub 6 (#57 Bases at right x=0.8) visible,
    # with #304 H2SO4 sitting on the left in Tub 5 and #305 NH4OH sitting on the right in Tub 6
    ev_segregated = c.post(
        "/api/evaluate-scene",
        json={
            "detections": [
                {"tag_id": 56, "cx": 0.22, "cy": 0.80},
                {"tag_id": 57, "cx": 0.78, "cy": 0.80},
                {"tag_id": 304, "cx": 0.24, "cy": 0.52},
                {"tag_id": 305, "cx": 0.76, "cy": 0.52},
            ]
        },
    ).json()
    assert ev_segregated["scene_context"]["method"] == "multi_shelf_proximity"
    assert ev_segregated["misplaced_count"] == 0
    assert ev_segregated["co_location_alerts"] == []


def test_target_bottle_search_and_highlight():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    c = client(mod)

    ev = c.post(
        "/api/evaluate-scene",
        json={
            "detections": [
                {"tag_id": 300, "cx": 0.35, "cy": 0.50},
                {"tag_id": 301, "cx": 0.70, "cy": 0.50},
            ],
            "target_query": "InstantBlue",
        },
    ).json()
    by_tag = {b["tag_id"]: b for b in ev["bottles"]}
    assert by_tag[301]["is_target"] is True
    assert by_tag[300]["is_target"] is False
    assert ev["target_matches"][0]["tag_id"] == 301
    assert ev["target_matches"][0]["in_view"] is True


class FakeElab:
    def __init__(self):
        self.comments: dict[int, list[str]] = {}
        self.links: dict[int, list[int]] = {}
        self.compound_links: dict[int, list[int]] = {}
        self.containers: dict[int, list[dict[str, Any]]] = {}
        self.uploads: dict[int, list[int]] = {}
        self.upload_requests: dict[int, list[bytes]] = {}
        self.upload_blobs: dict[tuple[int, int], bytes] = {}
        self.templates: dict[int, dict[str, Any]] = {}
        self.experiments: dict[int, dict[str, Any]] = {}
        self.exp_steps: dict[int, list[dict[str, Any]]] = {}
        self.exp_links: dict[int, list[int]] = {}
        self.exp_uploads: dict[int, list[int]] = {}
        self._next_exp_id = 500
        self.procurement_requests: list[dict[str, Any]] = []
        self.item_get_count: int = 0
        self._next_id = 3000
        self.items: dict[int, dict[str, Any]] = {
            15: {
                "id": 15,
                "category": 11,
                "title": "Ammonium chloride",
                "metadata_decoded": {
                    "extra_fields": {
                        "catalog_number": {"value": "A9434"},
                        "Storage condition": {"value": "RT"},
                        "ghs_signal": {"value": "Warning"},
                        "h_statements": {"value": ["H302", "H319"]},
                        "health_hazard_h": {"value": "2"},
                        "chemical_type": {"value": "Salt (nitrogen source)"},
                    }
                },
            },
            17: {
                "id": 17,
                "category": 4,
                "status": 1,
                "title": "BCH-001 — Ammonium chloride (500 g)",
                "metadata_decoded": {
                    "extra_fields": {
                        "vendor_item": {"value": 15},
                        "apriltag_id": {"value": "300"},
                        "current_quantity": {"value": "500", "unit": "g"},
                        "container_state": {"value": "In cabinet / location"},
                        "storage_location": {
                            "value": "Main Lab > General Shelving > Ambient Reagent Shelf",
                            "options": [],
                        },
                    }
                },
            },
            186: {
                "id": 186,
                "category": 2,
                "title": "YPD",
                "metadata_decoded": {
                    "extra_fields": {
                        "Storage condition": {"value": "RT"},
                        "ghs_signal": {"value": "None"},
                        "h_statements": {"value": ["Not classified"]},
                        "health_hazard_h": {"value": "1"},
                    }
                },
            },
            2001: {
                "id": 2001,
                "category": 16,
                "status": 1,
                "title": "VES-010 — 1 L GL45 bottle (Tare 512 g)",
                "metadata_decoded": {
                    "extra_fields": {
                        "vessel_id": {"value": "VES-010"},
                        "apriltag_id": {"value": "110"},
                        "tare_weight_g": {"value": "512"},
                        "vessel_state": {"value": "In use (holding batch)"},
                    }
                },
            },
            2002: {
                "id": 2002,
                "category": 4,
                "status": 1,
                "title": "BCH-010 — YPD (1000 mL) [VES-010]",
                "metadata_decoded": {
                    "extra_fields": {
                        "Batch ID": {"value": "BCH-010"},
                        "Parent resource": {"value": 186},
                        "vessel": {"value": 2001},
                        "current_quantity": {"value": "1000", "unit": "mL"},
                        "container_state": {"value": "In cabinet / location"},
                        "storage_location": {
                            "value": "Main Lab > General Shelving > Prepared Media & Buffers Shelf (RT)",
                            "options": [],
                        },
                    }
                },
            },
        }

    def handler(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.removeprefix("/api/v2")
        if req.method == "GET" and path == "/items":
            cat = int(req.url.params.get("cat", 0))
            extended = req.url.params.get("extended") == "1"
            rows = []
            for iid, it in self.items.items():
                if it["category"] != cat:
                    continue
                if extended:
                    rows.append({
                        "id": iid,
                        "title": it["title"],
                        "category": it["category"],
                        "status": it.get("status", 1),
                        "metadata": json.dumps(it.get("metadata_decoded") or {}),
                    })
                else:
                    rows.append({"id": iid, "title": it["title"]})
            return httpx.Response(200, json=rows)
        if req.method == "POST" and path == "/items":
            body = json.loads(req.content) if req.content else {}
            if not body.get("template"):
                return httpx.Response(
                    400,
                    json={"code": 400, "message": "Your team administrator has disabled creating Resources without using a template."},
                )
            new_id = self._next_id
            self._next_id += 1
            self.items[new_id] = {"id": new_id, "category": int(body["template"]), "status": 1, "title": "", "metadata_decoded": {"extra_fields": {}}}
            return httpx.Response(201, json={"id": new_id}, headers={"Location": f"/api/v2/items/{new_id}"})
        if path.startswith("/items/"):
            parts = path.strip("/").split("/")
            iid = int(parts[1])
            if req.method == "GET" and len(parts) == 2:
                self.item_get_count += 1
                return httpx.Response(200, json=self.items[iid])
            if req.method == "PATCH" and len(parts) == 2:
                body = json.loads(req.content)
                if "category" in body:
                    self.items[iid]["category"] = int(body["category"])
                if "title" in body:
                    self.items[iid]["title"] = body["title"]
                if "status" in body:
                    self.items[iid]["status"] = body["status"]
                if "metadata" in body:
                    self.items[iid]["metadata_decoded"] = json.loads(body["metadata"])
                return httpx.Response(200, json=self.items[iid])
            if req.method == "POST" and len(parts) == 3 and parts[2] == "comments":
                body = json.loads(req.content)
                self.comments.setdefault(iid, []).append(body["comment"])
                return httpx.Response(201, json={"id": 1})
            if req.method == "GET" and len(parts) == 3 and parts[2] == "items_links":
                lids = self.links.get(iid, [])
                return httpx.Response(200, json=[{"entityid": lid} for lid in lids])
            if req.method == "POST" and len(parts) == 4 and parts[2] == "items_links":
                # Mirror real eLabFTW: empty body / missing Content-Type returns 400
                if not req.content or not req.headers.get("content-type", "").startswith("application/json"):
                    return httpx.Response(400, json={"error": "JSON body required"})
                json.loads(req.content)
                target_id = int(parts[3])
                self.links.setdefault(iid, []).append(target_id)
                return httpx.Response(201, json={"id": 1})
            if req.method == "POST" and len(parts) == 4 and parts[2] == "compounds_links":
                if not req.content or not req.headers.get("content-type", "").startswith("application/json"):
                    return httpx.Response(400, json={"error": "JSON body required"})
                json.loads(req.content)
                cid = int(parts[3])
                self.compound_links.setdefault(iid, []).append(cid)
                return httpx.Response(201, json={"id": 1})
            if req.method == "POST" and len(parts) == 4 and parts[2] == "containers":
                body = json.loads(req.content)
                sid = int(parts[3])
                self.containers.setdefault(iid, []).append({"storage_id": sid, **body})
                return httpx.Response(201, json={"id": 1})
            if req.method == "POST" and len(parts) == 3 and parts[2] == "uploads":
                self.uploads.setdefault(iid, []).append(len(req.content))
                self.upload_requests.setdefault(iid, []).append(req.content)
                return httpx.Response(201, json={"id": 1})
            if req.method == "GET" and len(parts) == 4 and parts[2] == "uploads":
                uid = int(parts[3])
                blob = self.upload_blobs.get((iid, uid))
                if blob is not None:
                    return httpx.Response(200, content=blob)
                return httpx.Response(404, json={"error": "upload not found"})
        if path == "/experiments_templates" and req.method == "GET":
            return httpx.Response(200, json=list(self.templates.values()))
        if path.startswith("/experiments_templates/") and req.method == "GET":
            tid = int(path.rstrip("/").split("/")[-1])
            t = self.templates.get(tid)
            return httpx.Response(200, json=t) if t else httpx.Response(404, json={"error": "not found"})
        if path == "/experiments" and req.method == "POST":
            body = json.loads(req.content) if req.content else {}
            eid = self._next_exp_id
            self._next_exp_id += 1
            tmpl_id = body.get("template_id")
            self.experiments[eid] = {"id": eid, "title": "", "body": "", "template_id": tmpl_id}
            if tmpl_id and int(tmpl_id) in self.templates:
                t_steps = self.templates[int(tmpl_id)].get("steps") or []
                self.exp_steps[eid] = [
                    {"id": eid * 100 + idx, "ordering": idx + 1, "body": st["body"], "finished": 0}
                    for idx, st in enumerate(t_steps)
                ]
            else:
                self.exp_steps[eid] = []
            return httpx.Response(201, json={"id": eid}, headers={"Location": f"/api/v2/experiments/{eid}"})
        if path.startswith("/experiments/"):
            parts = path.strip("/").split("/")
            eid = int(parts[1])
            if req.method == "PATCH" and len(parts) == 2:
                body = json.loads(req.content)
                self.experiments[eid].update(body)
                return httpx.Response(200, json=self.experiments[eid])
            if req.method == "GET" and len(parts) == 3 and parts[2] == "steps":
                return httpx.Response(200, json=self.exp_steps.get(eid, []))
            if req.method == "PATCH" and len(parts) == 4 and parts[2] == "steps":
                sid = int(parts[3])
                body = json.loads(req.content)
                for st in self.exp_steps.get(eid, []):
                    if int(st["id"]) == sid:
                        st.update(body)
                        return httpx.Response(200, json=st)
                return httpx.Response(404, json={"error": "step not found"})
            if req.method == "POST" and len(parts) == 4 and parts[2] == "items_links":
                if not req.content or not req.headers.get("content-type", "").startswith("application/json"):
                    return httpx.Response(400, json={"error": "JSON body required"})
                json.loads(req.content)
                self.exp_links.setdefault(eid, []).append(int(parts[3]))
                return httpx.Response(201, json={"id": 1})
            if req.method == "POST" and len(parts) == 3 and parts[2] == "uploads":
                self.exp_uploads.setdefault(eid, []).append(len(req.content))
                return httpx.Response(201, json={"id": 1})
        if path == "/teams/1/procurement_requests" and req.method == "GET":
            return httpx.Response(200, json=self.procurement_requests)
        if path == "/teams/1/procurement_requests" and req.method == "POST":
            body = json.loads(req.content)
            new_pr_id = max([int(p["id"]) for p in self.procurement_requests] + [100]) + 1
            pr_obj = {
                "id": new_pr_id,
                "entity_id": int(body["entity_id"]),
                "qty_ordered": int(body.get("qty_ordered") or 1),
                "qty_received": 0,
                "body": body.get("body") or "",
                "quote": int(body.get("quote") or 0),
                "state": 10,
                "state_human": "Pending",
            }
            self.procurement_requests.append(pr_obj)
            return httpx.Response(201, headers={"Location": f"/api/v2/teams/1/procurement_requests/{new_pr_id}"}, json=pr_obj)
        if path.startswith("/teams/1/procurement_requests/") and req.method == "PATCH":
            pr_id = int(path.rstrip("/").split("/")[-1])
            body = json.loads(req.content)
            for pr in self.procurement_requests:
                if int(pr["id"]) == pr_id:
                    pr.update(body)
                    return httpx.Response(200, json=pr)
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(404, json={"error": f"unhandled {req.method} {path}"})


def test_fake_elab_live_sync_vessel_batch_resolution_and_write_back_actions():
    fake = FakeElab()
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-key"})
    mod._transport = httpx.MockTransport(fake.handler)
    c = client(mod)

    boot = c.get("/api/bootstrap?refresh=1").json()
    assert boot["live_source"] is True
    assert fake.item_get_count == 0, f"expected 0 per-item GETs with ?extended=1, got {fake.item_get_count}"

    # Reusable Vessel #110 (VES-010) must automatically resolve its linked active batch BCH-010 (YPD)
    v_tag = boot["tags"]["110"]
    assert v_tag["pool"] == "vessel"
    assert v_tag["item_id"] == 2002
    assert "BCH-010" in v_tag["code"] and "VES-010" in v_tag["code"]
    assert v_tag["current_storage_id"] == 23

    # Unsafe move of Ammonium chloride (#17, RT salt) to +4 °C Fridge (#27) must be blocked by COSHH/temp check
    bad_move = c.post("/api/items/17/action", json={"action": "move", "storage_id": 27})
    assert bad_move.status_code == 400
    assert "Temperature mismatch" in bad_move.json()["detail"]

    # Valid move of Ammonium chloride (#17) to Prepared Media Shelf (#23) succeeds and logs audit comment
    ok_move = c.post("/api/items/17/action", json={"action": "move", "storage_id": 23})
    assert ok_move.status_code == 200
    assert ok_move.json()["item"]["current_storage_id"] == 23
    assert any("user@example.org" in cm for cm in fake.comments[17])


def test_tag_codes_endpoint():
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    c = client(mod)
    r = c.get("/api/tag-codes")
    assert r.status_code == 200
    data = r.json()
    assert data["family"] == "tag36h11"
    assert len(data["codes_36bit"]) == 587


def test_receive_extract_with_litellm_mock():
    fake = FakeElab()
    mod_no_key = load({"INVENTORY_DEV_EMAIL": "user@example.org"})
    assert client(mod_no_key).post(
        "/api/receive/extract",
        json={"image_data_url": "data:image/jpeg;base64,AQID"},
    ).status_code == 503

    mod = load({
        "INVENTORY_DEV_EMAIL": "user@example.org",
        "INVENTORY_ELAB_API_KEY": "fake-elab",
        "INVENTORY_LITELLM_API_KEY": "fake-llm-key",
        "INVENTORY_LITELLM_MODEL": "gpt-4o-mini",
        "INVENTORY_LITELLM_REASONING_EFFORT": "low",
    })
    mod._transport = httpx.MockTransport(fake.handler)

    captured: dict[str, Any] = {}

    def llm_handler(req: httpx.Request) -> httpx.Response:
        captured["auth_header"] = req.headers.get("authorization")
        captured["litellm_key_header"] = req.headers.get("x-litellm-key")
        captured["body"] = json.loads(req.content)
        content = json.dumps({
            "substance_name": "Ammonium chloride",
            "supplier": "Sigma-Aldrich",
            "catalog_number": "A9434",
            "lot_number": "LOT-9988",
            "quantity_value": "500",
            "quantity_unit": "g",
            "expiry": "2028-01-01",
            "storage_temp": "RT",
            "ghs_signal": "Warning",
            "h_statements": ["H302", "H319"],
            "matched_vendor_item_id": 15,
            "notes": "ACS reagent >=99.5%",
        })
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    mod._llm_transport = httpx.MockTransport(llm_handler)
    c = client(mod)

    resp = c.post(
        "/api/receive/extract",
        json={"image_data_url": "data:image/jpeg;base64,/9j/4AAQSkZJRg=="},
    )
    assert resp.status_code == 200
    data = resp.json()
    # A plain OpenAI-compatible endpoint gets the key in the standard header.
    assert captured["auth_header"] == "Bearer fake-llm-key"
    assert captured["litellm_key_header"] is None
    assert captured["body"]["model"] == "gpt-4o-mini"
    assert captured["body"]["max_tokens"] == 4096
    assert captured["body"]["reasoning_effort"] == "low"
    assert data["model_alias"] == "gpt-4o-mini"
    assert data["extracted"]["matched_vendor_item_id"] == 15
    assert data["suggested_storage_id"] == 21
    assert data["suggested_apriltag_id"] == 301


def test_receive_extract_truncation_and_gcs_archive():
    fake = FakeElab()
    mod = load({
        "INVENTORY_DEV_EMAIL": "user@example.org",
        "INVENTORY_ELAB_API_KEY": "fake-elab",
        "INVENTORY_LITELLM_API_KEY": "fake-llm-key",
        "INVENTORY_ARCHIVE_BUCKET": "lab-uploads-bucket",
    })
    mod._transport = httpx.MockTransport(fake.handler)

    gcs_uploads: list[dict[str, Any]] = []
    gcs_fail = {"enabled": False}

    def gcs_handler(req: httpx.Request) -> httpx.Response:
        if gcs_fail["enabled"]:
            return httpx.Response(500, text="boom")
        gcs_uploads.append({
            "url": str(req.url),
            "content_type": req.headers.get("content-type"),
            "body": req.content,
        })
        return httpx.Response(200, json={"name": req.url.params.get("name")})

    mod._gcs_transport = httpx.MockTransport(gcs_handler)

    # 1) Truncated JSON (finish_reason=length) must return 502 (not 400) and archive error + photo
    def truncated_llm(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "length",
                        "message": {"content": '{"substance_name": "Tris-Glycine", "quantity_unit": "mL",\n  "'},
                    }
                ],
                "usage": {"prompt_tokens": 1459, "completion_tokens": 1024},
            },
        )

    mod._llm_transport = httpx.MockTransport(truncated_llm)
    c = client(mod)

    r_trunc = c.post(
        "/api/receive/extract",
        json={"image_data_url": "data:image/jpeg;base64,/9j/4AAQSkZJRg=="},
    )
    assert r_trunc.status_code == 502, f"Expected 502 on truncated JSON, got {r_trunc.status_code}: {r_trunc.text}"
    assert "finish_reason=length" in r_trunc.json()["detail"]
    assert len(gcs_uploads) == 2
    assert any("photo.jpg" in u["url"] and u["content_type"] == "image/jpeg" for u in gcs_uploads)
    err_rec = next(json.loads(u["body"]) for u in gcs_uploads if "result.json" in u["url"])
    assert err_rec["status"] == "error"
    assert err_rec["finish_reason"] == "length"
    assert err_rec["actor_email"] == "user@example.org"

    # 2) Valid extraction archives photo + parsed result, and GCS failure does not break the response
    gcs_uploads.clear()

    def ok_llm(_req: httpx.Request) -> httpx.Response:
        content = json.dumps({
            "substance_name": "Tris-Glycine SDS Sample Buffer (2X)",
            "supplier": "Invitrogen",
            "catalog_number": "",
            "lot_number": "3485782",
            "quantity_value": "20",
            "quantity_unit": "mL",
            "expiry": "2027-06-11",
            "storage_temp": "4",
            "ghs_signal": "None",
            "h_statements": [],
            "matched_vendor_item_id": None,
            "notes": "",
        })
        return httpx.Response(
            200,
            json={"choices": [{"finish_reason": "stop", "message": {"content": content}}]},
        )

    mod._llm_transport = httpx.MockTransport(ok_llm)
    r_ok = c.post(
        "/api/receive/extract",
        json={"image_data_url": "data:image/jpeg;base64,/9j/4AAQSkZJRg=="},
    )
    assert r_ok.status_code == 200
    assert len(gcs_uploads) == 2
    ok_rec = next(json.loads(u["body"]) for u in gcs_uploads if "result.json" in u["url"])
    assert ok_rec["status"] == "ok"
    assert ok_rec["extracted"]["lot_number"] == "3485782"

    # 3) GCS outage is best-effort and must not fail extraction
    gcs_fail["enabled"] = True
    r_gcs_down = c.post(
        "/api/receive/extract",
        json={"image_data_url": "data:image/jpeg;base64,/9j/4AAQSkZJRg=="},
    )
    assert r_gcs_down.status_code == 200


def test_receive_extract_cloud_run_iam_proxy_auth_and_local_archive():
    import tempfile

    archive_dir = tempfile.mkdtemp(prefix="nventory-archive-")
    try:
        fake = FakeElab()
        mod = load({
            "INVENTORY_DEV_EMAIL": "user@example.org",
            "INVENTORY_ELAB_API_KEY": "fake-elab",
            "INVENTORY_LITELLM_API_KEY": "fake-llm-key",
            "INVENTORY_LITELLM_ID_TOKEN": "fake-id-token",
            "INVENTORY_ARCHIVE_DIR": archive_dir,
        })
        mod._transport = httpx.MockTransport(fake.handler)
        captured: dict[str, Any] = {}

        def llm_handler(req: httpx.Request) -> httpx.Response:
            captured["authorization"] = req.headers.get("authorization")
            captured["x_litellm_key"] = req.headers.get("x-litellm-key")
            content = json.dumps({"substance_name": "Sodium chloride", "lot_number": "LOT-1", "h_statements": []})
            return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": content}}]})

        mod._llm_transport = httpx.MockTransport(llm_handler)
        r = client(mod).post(
            "/api/receive/extract",
            json={"image_data_url": "data:image/jpeg;base64,/9j/4AAQSkZJRg=="},
        )
        assert r.status_code == 200, r.text
        # Behind Cloud Run IAM the ID token takes Authorization and the key moves to LiteLLM's header.
        assert captured["authorization"] == "Bearer fake-id-token"
        assert captured["x_litellm_key"] == "Bearer fake-llm-key"

        photos = list(Path(archive_dir).rglob("photo.jpg"))
        results = list(Path(archive_dir).rglob("result.json"))
        assert len(photos) == 1 and len(results) == 1
        assert photos[0].parent == results[0].parent
        assert photos[0].relative_to(archive_dir).parts[0] == "receive-extract"
        rec = json.loads(results[0].read_text())
        assert rec["status"] == "ok"
        assert rec["extracted"]["lot_number"] == "LOT-1"
    finally:
        shutil.rmtree(archive_dir, ignore_errors=True)

    # On Cloud Run, an endpoint that is not itself a Cloud Run service never gets an ID token.
    import anyio

    mod_openai = load({"K_SERVICE": "nventory", "INVENTORY_LITELLM_URL": "https://api.openai.com"})
    assert anyio.run(mod_openai._get_litellm_id_token) == ""


def test_receive_create_batch_against_fake_elab():
    fake = FakeElab()
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)
    c = client(mod)

    # Incompatible shelf (+4 °C Fridge #27 for RT Ammonium chloride vendor_item_id=15) must return 400
    bad = c.post(
        "/api/receive/create-batch",
        json={
            "substance_name": "Ammonium chloride",
            "quantity_value": "500",
            "quantity_unit": "g",
            "storage_id": 27,
            "vendor_item_id": 15,
            "apriltag_id": 301,
        },
    )
    assert bad.status_code == 400
    assert "Temperature mismatch" in bad.json()["detail"]

    # Valid shelf (#21 Reagent Shelf A) succeeds, auto-increments BCH-011, links vendor item, uploads photo, logs comment
    ok = c.post(
        "/api/receive/create-batch",
        json={
            "substance_name": "Ammonium chloride",
            "quantity_value": "500",
            "quantity_unit": "g",
            "lot_number": "LOT-9988",
            "expiry": "2028-01-01",
            "storage_id": 21,
            "vendor_item_id": 15,
            "apriltag_id": 301,
            "supplier": "Sigma-Aldrich",
            "catalog_number": "A9434",
            "notes": "ACS reagent",
            "image_data_url": "data:image/jpeg;base64,/9j/4AAQ",
        },
    )
    assert ok.status_code == 200
    res = ok.json()
    assert res["ok"] is True
    assert res["code"] == "BCH-011"
    assert res["apriltag_id"] == 301
    assert res["storage_id"] == 21
    assert res["photo_uploaded"] is True
    assert res["persisted"] == "elabftw"

    iid = res["item_id"]
    assert fake.items[iid]["category"] == 4
    assert 15 in fake.links[iid]
    assert len(fake.uploads[iid]) == 1
    assert any("user@example.org" in cm for cm in fake.comments[iid])


def test_label_preview_and_print_with_printer_mock():
    fake = FakeElab()

    # 1. Unconfigured printer: bootstrap reports False, preview returns 200 with preview_error, print returns 503
    mod_unconf = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod_unconf._transport = httpx.MockTransport(fake.handler)
    c_unconf = client(mod_unconf)
    assert c_unconf.get("/api/bootstrap?refresh=1").json()["printer_configured"] is False
    unconf_prev = c_unconf.post("/api/items/17/labels/preview", json={})
    assert unconf_prev.status_code == 200
    assert unconf_prev.json()["printer_configured"] is False
    assert all(lb["preview_error"] == "Printer service token not configured" for lb in unconf_prev.json()["labels"])
    assert c_unconf.post("/api/items/17/labels/print", json={}).status_code == 503

    # 2. Configured printer with mock transport
    mod = load({
        "INVENTORY_DEV_EMAIL": "user@example.org",
        "INVENTORY_ELAB_API_KEY": "fake-elab",
        "INVENTORY_ELAB_URL": "https://elab.example.org",
            "INVENTORY_PRINTER_URL": "https://printer.example.org",
        "INVENTORY_PRINTER_CF_CLIENT_ID": "cf-id-123",
        "INVENTORY_PRINTER_CF_CLIENT_SECRET": "cf-sec-456",
    })
    mod._transport = httpx.MockTransport(fake.handler)

    preview_calls: list[dict[str, Any]] = []
    print_calls: list[dict[str, Any]] = []
    auth_headers_seen: list[tuple[str | None, str | None]] = []
    force_auth_redirect = {"enabled": False}

    def printer_handler(req: httpx.Request) -> httpx.Response:
        auth_headers_seen.append((
            req.headers.get("cf-access-client-id"),
            req.headers.get("cf-access-client-secret"),
        ))
        if force_auth_redirect["enabled"]:
            return httpx.Response(302, headers={"Location": "https://lab.cloudflareaccess.com/cdn-cgi/access/login"})

        body = json.loads(req.content)
        if req.url.path == "/api/preview":
            preview_calls.append(body)
            design = body["design"]
            boxes = []
            for el in design.get("elements", []):
                if el.get("type") == "text":
                    # Simulate title overflowing QR x=21.4 on first attempt at 6.5pt, fitting once shrunk
                    if el["id"] == "title" and float(el.get("font_size_pt", 6.5)) >= 6.4:
                        boxes.append({"id": "title", "type": "text", "x": 1.2, "y": 1.0, "w": 22.0, "h": 2.2})
                    else:
                        boxes.append({"id": el["id"], "type": "text", "x": el["x"], "y": el["y"], "w": 10.0, "h": 2.0})
                elif el.get("type") == "qr":
                    boxes.append({"id": el["id"], "type": "qr", "x": el["x"], "y": el["y"], "w": el["size"], "h": el["size"]})
                else:
                    boxes.append({"id": el["id"], "type": "image", "x": el["x"], "y": el["y"], "w": el["width"], "h": el["height"]})
            # Alternate raw base64 and data URL to verify normalization
            img = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
            if len(preview_calls) % 2 == 0:
                img = f"data:image/png;base64,{img}"
            return httpx.Response(200, json={"image": img, "boxes": boxes})

        if req.url.path == "/api/print":
            print_calls.append(body)
            return httpx.Response(200, json={"ok": True, "printed": body["options"]["copies"]})

        return httpx.Response(404, json={"detail": "not found"})

    mod._printer_transport = httpx.MockTransport(printer_handler)
    c = client(mod)

    boot = c.get("/api/bootstrap?refresh=1").json()
    assert boot["printer_configured"] is True

    # Hazardous batch (#17 Ammonium chloride, Warning, H302+H319, tag #300) -> 3 labels: qr, ghs, apriltag
    prev = c.post("/api/items/17/labels/preview", json={}).json()
    assert prev["printer_configured"] is True
    assert prev["code"] == "BCH-001"
    labels = prev["labels"]
    assert [lb["kind"] for lb in labels] == ["qr", "ghs", "apriltag"]

    qr_lb, ghs_lb, tag_lb = labels
    assert qr_lb["copies"] == 1
    assert qr_lb["image_data_url"].startswith("data:image/png;base64,")
    assert qr_lb["overflows"] == []
    assert qr_lb["preview_error"] is None
    # Verify auto-fit shrunk the title font size below 6.5pt
    title_el = next(el for el in qr_lb["design"]["elements"] if el["id"] == "title")
    assert title_el["font_size_pt"] < 6.5
    qr_el = next(el for el in qr_lb["design"]["elements"] if el["id"] == "qr")
    assert qr_el["data"] == "https://elab.example.org/database.php?mode=view&id=17"

    assert ghs_lb["copies"] == 1
    ghs_img = next(el for el in ghs_lb["design"]["elements"] if el["id"] == "ghs_0")
    assert ghs_img["data_url"].startswith("data:image/png;base64,")
    assert ghs_img["data_url"] == mod.GHS_PICTOGRAMS["GHS07"]

    assert tag_lb["copies"] == 2
    tag_img = next(el for el in tag_lb["design"]["elements"] if el["id"] == "apriltag")
    assert tag_img["data_url"].startswith("data:image/png;base64,")
    assert len(tag_img["data_url"]) > 100

    assert all(h == ("cf-id-123", "cf-sec-456") for h in auth_headers_seen)

    # Selective print: only qr (default 1x) and apriltag (overridden 3x)
    pr = c.post(
        "/api/items/17/labels/print",
        json={"kinds": ["qr", "apriltag"], "copies": {"apriltag": 3}},
    )
    assert pr.status_code == 200
    pr_json = pr.json()
    assert pr_json["ok"] is True
    assert pr_json["total_labels"] == 4
    assert [(p["kind"], p["copies"]) for p in pr_json["printed"]] == [("qr", 1), ("apriltag", 3)]
    assert len(print_calls) == 2
    assert print_calls[0]["options"] == {"copies": 1}
    assert print_calls[1]["options"] == {"copies": 3}

    # Non-hazardous batch (#2002 YPD in VES-010, tag #110) omits ghs
    prev_nonhaz = c.post("/api/items/2002/labels/preview", json={}).json()
    assert [lb["kind"] for lb in prev_nonhaz["labels"]] == ["qr", "apriltag"]

    # Cloudflare Access redirect (302) is surfaced cleanly
    force_auth_redirect["enabled"] = True
    prev_err = c.post("/api/items/17/labels/preview", json={}).json()
    assert "Cloudflare Access Service Token" in prev_err["labels"][0]["preview_error"]
    print_err = c.post("/api/items/17/labels/print", json={"kinds": ["qr"]})
    assert print_err.status_code == 502
    assert "Cloudflare Access Service Token" in print_err.json()["detail"]


def test_receive_discrepancy_vendor_update_and_confirm_putaway():
    fake = FakeElab()
    # Add an under-classified TBE 5X vendor item (mimicking #1225 before fix)
    fake.items[1225] = {
        "id": 1225,
        "category": 11,
        "title": "TBE Buffer 5X Sterile Stock Solution",
        "metadata_decoded": {
            "extra_fields": {
                "catalog_number": {"value": "TBE5-1000"},
                "h_statements": {"type": "select", "value": ["Not classified"], "allow_multi_values": True},
                "storage_class": {
                    "type": "select",
                    "value": "Main Lab > General Shelving > Ambient Reagent Shelf",
                    "options": [
                        "Main Lab > General Shelving > Ambient Reagent Shelf"
                    ],
                },
                "sds_drive_url": {"value": "https://formedium.com/products/tbe-buffer"},
            }
        },
        "items_links": [],
        "compounds_links": [{"id": 4, "name": "Boric Acid"}],
    }
    fake.procurement_requests.append({
        "id": 25,
        "entity_id": 1225,
        "qty_ordered": 1,
        "qty_received": 0,
        "state": 20,
    })

    mod = load({
        "INVENTORY_DEV_EMAIL": "user@example.org",
        "INVENTORY_ELAB_API_KEY": "fake-elab",
        "INVENTORY_LITELLM_API_KEY": "fake-llm",
    })
    mod._transport = httpx.MockTransport(fake.handler)

    def llm_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps({
                                "substance_name": "TBE BUFFER (5X)",
                                "supplier": "Formedium",
                                "catalog_number": "TBE5-1000",
                                "lot_number": "AT/08/26/692",
                                "quantity_value": "1",
                                "quantity_unit": "L",
                                "expiry": "2027-11-05",
                                "storage_temp": "RT",
                                "ghs_signal": "Danger",
                                "h_statements": ["H360FD"],
                                "matched_vendor_item_id": 1225,
                                "notes": "Store away from light",
                            })
                        },
                    }
                ]
            },
        )

    mod._llm_transport = httpx.MockTransport(llm_handler)
    c = client(mod)

    # 1. Extract must detect discrepancy and fail-safe toward the stricter bottle label (Tub 3 CMR, #16)
    ex = c.post("/api/receive/extract", json={"image_data_url": "data:image/jpeg;base64,/9j/4AAQ"}).json()
    disc = ex["discrepancy"]
    assert disc["has_discrepancy"] is True
    assert disc["bottle_stricter"] is True
    assert "ghs_signal" in disc["fields"] and "h_statements" in disc["fields"]
    assert ex["default_hazard_source"] == "bottle"
    assert ex["suggested_storage_id"] == 16

    # 2. Creating batch with hazard_source="bottle" + update_vendor_item=True links item, compound, container, and updates #1225
    cr = c.post(
        "/api/receive/create-batch",
        json={
            "substance_name": "TBE BUFFER (5X)",
            "quantity_value": "1",
            "quantity_unit": "L",
            "lot_number": "AT/08/26/692",
            "expiry": "2027-11-05",
            "vendor_item_id": 1225,
            "storage_id": 16,
            "apriltag_id": 366,
            "ghs_signal": "Danger",
            "h_statements": ["H360FD"],
            "storage_temp": "RT",
            "hazard_source": "bottle",
            "update_vendor_item": True,
        },
    )
    assert cr.status_code == 200, cr.text
    res = cr.json()
    iid = res["item_id"]
    assert res["ghs_signal"] == "Danger"
    assert res["h_statements"] == ["H360FD"]
    assert res["sds_url"] == "https://formedium.com/products/tbe-buffer"
    assert res["vendor_item_updated"] is True
    assert res["procurement_updated"] == {"id": 25, "qty_received": 1, "qty_ordered": 1, "state": 40, "po_ref": "Unassigned PO"}
    assert fake.procurement_requests[0]["qty_received"] == 1
    assert fake.procurement_requests[0]["state"] == 40
    assert 1225 in fake.links[iid]
    assert 4 in fake.compound_links[iid]
    assert fake.containers[iid][0]["storage_id"] == 16
    assert fake.items[1225]["metadata_decoded"]["extra_fields"]["ghs_signal"]["value"] == "Danger"
    assert fake.items[1225]["metadata_decoded"]["extra_fields"]["h_statements"]["value"] == ["H360FD"]

    # 3. Confirm put-away records audit comment and verified status
    pa = c.post(f"/api/items/{iid}/action", json={"action": "confirm_putaway"})
    assert pa.status_code == 200, pa.text
    assert any("Put-away confirmed" in cm and "H360FD" in cm for cm in fake.comments[iid])


def test_procurement_open_consumables_po_and_sds_gate():
    fake = FakeElab()
    # Add a consumable vendor item (gloves) and a reagent vendor item with only a product page (no PDF SDS)
    fake.items[1251] = {
        "id": 1251,
        "category": 11,
        "title": "Ansell Nitrile Exam Gloves (Medium)",
        "metadata_decoded": {
            "extra_fields": {
                "catalog_number": {"value": "553353-100"},
                "storage_class": {"value": "Main Lab > Dry Consumables > Shelf A — Dry Lab Consumables & Plasticware"},
                "h_statements": {"value": ["Not classified"]},
            }
        },
        "items_links": [],
        "compounds_links": [],
    }
    fake.items[1225] = {
        "id": 1225,
        "category": 11,
        "title": "TBE Buffer 5X Stock",
        "metadata_decoded": {
            "extra_fields": {
                "catalog_number": {"value": "TBE5-1000"},
                "h_statements": {"value": ["Not classified"]},
                "sds_drive_url": {"value": "https://formedium.com/products/tbe-buffer"},
            }
        },
        "items_links": [],
        "compounds_links": [],
    }
    fake.procurement_requests.extend([
        {
            "id": 52,
            "entity_id": 1251,
            "entity_title": "Ansell Nitrile Exam Gloves (Medium)",
            "qty_ordered": 1,
            "qty_received": 0,
            "state": 20,
            "state_human": "Validated",
            "body": "Atom Scientific #553353-100 — Ordered on PO ASLAB-PO0002 (2026-11-25)",
        },
        {
            "id": 25,
            "entity_id": 1225,
            "entity_title": "TBE Buffer 5X Stock",
            "qty_ordered": 1,
            "qty_received": 0,
            "state": 20,
            "state_human": "Validated",
            "body": "Formedium #TBE5-1000 — Ordered on PO FMLAB-PO0001 (2026-11-25)",
        },
    ])

    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)
    c = client(mod)

    # 1. Open procurement view groups by PO, flags consumable vs reagent, and runs SDS gate
    op = c.get("/api/procurement/open").json()
    by_id = {r["id"]: r for r in op["open_requests"]}
    assert by_id[52]["po_ref"] == "ASLAB-PO0002"
    assert by_id[52]["is_consumable"] is True
    assert by_id[52]["sds_gate"]["status"] == "ok"

    assert by_id[25]["po_ref"] == "FMLAB-PO0001"
    assert by_id[25]["is_consumable"] is False
    assert by_id[25]["sds_gate"]["status"] == "missing_sds"
    assert len(by_id[25]["sds_gate"]["warnings"]) >= 1

    # 2. One-tap consumable receive marks ASLAB-PO0002 fully received for closeout without creating a BCH-NNN batch
    items_before = len(fake.items)
    rc = c.post("/api/procurement/52/receive-consumable", json={"qty": 1})
    assert rc.status_code == 200, rc.text
    rc_data = rc.json()
    assert rc_data["state"] == 40
    assert rc_data["qty_received"] == 1
    assert len(fake.items) == items_before  # No batch/AprilTag burned
    assert rc_data["po_status"]["fully_received"] is True
    assert "ASLAB-PO0002" in rc_data["po_status"]["po_ready_message"]
    assert any("Received consumable" in cm for cm in fake.comments[1251])

    # 3. Direct procurement request runs SDS/COSHH gate before ordering
    pr_new = c.post("/api/procurement/request", json={"vendor_item_id": 1225, "qty_ordered": 2, "notes": "For gels"})
    assert pr_new.status_code == 200, pr_new.text
    pr_json = pr_new.json()
    assert pr_json["sds_gate"]["status"] == "missing_sds"
    created_pr = next(p for p in fake.procurement_requests if p["id"] == pr_json["id"])
    assert created_pr["state"] == 10
    assert "SDS/COSHH CHECK NEEDED" in created_pr["body"]

    # 4. eLabFTW-attached SDS PDF + fresh date -> ok; old (>3yr) date -> stale_sds
    fresh_gate = mod._assess_vendor_sds_gate({
        "sds_drive_url": "https://elab.example.org/app/download.php?f=sds_tbe.pdf",
        "sds_version_date": "2026-01-10",
        "ghs_signal": "Danger",
        "h_statements": ["H360FD"],
    })
    assert fresh_gate["status"] == "ok" and fresh_gate["warnings"] == [] and fresh_gate["is_stale"] is False

    stale_gate = mod._assess_vendor_sds_gate({
        "sds_drive_url": "https://elab.example.org/app/download.php?f=sds_old.pdf",
        "sds_version_date": "2020-01-15",
        "ghs_signal": "Warning",
        "h_statements": ["H315"],
    })
    assert stale_gate["status"] == "stale_sds" and stale_gate["is_stale"] is True
    assert any(">3 years old" in w for w in stale_gate["warnings"])


def test_multi_bottle_pack_receive_and_low_stock_reorder():
    fake = FakeElab()
    fake.procurement_requests.append({
        "id": 80,
        "entity_id": 15,
        "entity_title": "Ammonium chloride",
        "qty_ordered": 1,
        "qty_received": 0,
        "state": 20,
        "body": "Ordered 1x 3-pack on PO ASLAB-PO0001",
    })
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)
    c = client(mod)

    # 1. Multi-pack intake: 3 identical bottles created, 3 sequential AprilTags, procurement incremented by 1 pack
    cr = c.post(
        "/api/receive/create-batch",
        json={
            "substance_name": "Ammonium chloride",
            "quantity_value": "500",
            "quantity_unit": "g",
            "vendor_item_id": 15,
            "storage_id": 21,
            "apriltag_id": 301,
            "bottle_count": 3,
            "procurement_qty_increment": 1,
        },
    )
    assert cr.status_code == 200, cr.text
    res = cr.json()
    assert res["bottle_count"] == 3
    assert len(res["created_batches"]) == 3
    assert [b["apriltag_id"] for b in res["created_batches"]] == [301, 302, 303]
    assert res["procurement_updated"]["qty_received"] == 1
    assert res["procurement_updated"]["state"] == 40
    assert res["po_status"]["fully_received"] is True
    for b in res["created_batches"]:
        assert 15 in fake.links[b["item_id"]]
        assert fake.containers[b["item_id"]][0]["storage_id"] == 21

    # 2. Mark Low & Request Reorder on the first bottle creates a Pending procurement request
    first_id = res["created_batches"][0]["item_id"]
    lo = c.post(f"/api/items/{first_id}/action", json={"action": "mark_low_reorder"})
    assert lo.status_code == 200, lo.text
    lo_json = lo.json()
    assert lo_json["procurement_request_id"] is not None
    new_pr = next(p for p in fake.procurement_requests if p["id"] == lo_json["procurement_request_id"])
    assert new_pr["entity_id"] == 15
    assert new_pr["state"] == 10
    assert "Low stock reorder" in new_pr["body"]


def test_shelf_audit_complete_verifies_found_and_flags_missing():
    fake = FakeElab()
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)
    c = client(mod)

    resp = c.post(
        "/api/audit/complete",
        json={
            "storage_id": 21,
            "found_item_ids": [17],
            "missing_item_ids": [2002],
            "unexpected_item_ids": [],
            "flag_missing": True,
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is True
    assert data["verified_count"] == 1
    assert data["flagged_missing_count"] == 1
    assert fake.items[17]["status"] == 1
    assert any("Shelf audit verified" in cm for cm in fake.comments[17])
    assert fake.items[2002]["status"] == 3
    assert any("missing from" in cm for cm in fake.comments[2002])


def test_media_prep_workflow_vessels_batch_experiment_and_labels():
    import base64
    import io
    import openpyxl

    fake = FakeElab()
    # Build a real recipe.xlsx for 10X YNB (#174) referencing vendor item #15 (which has BCH-001 #17 in stock)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Recipe"
    ws["A1"], ws["B1"], ws["C1"], ws["D1"] = "Target Volume (mL)", 100, "Scale Factor", "=B1/1000"
    ws.append([])
    ws.append(["Component", "Source ID", "Per 1 L", "For Target Vol", "Unit", "Basis / Notes"])
    ws.append(["Ammonium chloride", "item:15", 100, "=C4*D1", "g", "10% w/v"])
    ws.append(["Ammonium sulfate", "item:1219", 100, "=C5*D1", "g", "10% w/v (out of stock)"])
    buf = io.BytesIO()
    wb.save(buf)
    xlsx_bytes = buf.getvalue()

    # Parent composite recipe BMGY (#171) using 10X YNB (#174)
    wb_bmgy = openpyxl.Workbook()
    ws_b = wb_bmgy.active
    ws_b["A1"], ws_b["B1"], ws_b["C1"], ws_b["D1"] = "Target Volume (mL)", 1000, "Scale Factor", "=B1/1000"
    ws_b.append([])
    ws_b.append(["Component", "Source ID", "Per 1 L", "For Target Vol", "Unit", "Basis / Notes"])
    ws_b.append(["10X YNB", "item:174", 100, "=C4*D1", "mL", "10% v/v"])
    buf_b = io.BytesIO()
    wb_bmgy.save(buf_b)
    fake.items[171] = {
        "id": 171,
        "category": 2,
        "status": 1,
        "title": "BMGY",
        "metadata_decoded": {
            "extra_fields": {
                "Storage condition": {"type": "select", "value": "4"},
                "Sterilisation method": {"type": "select", "value": "Autoclave"},
                "physical_state": {"type": "select", "value": "Aqueous solution"},
                "h_statements": {"type": "select", "value": ["Not classified"]},
            }
        },
        "uploads": [{"id": 78, "real_name": "recipe.xlsx"}],
    }
    fake.upload_blobs[(171, 78)] = buf_b.getvalue()

    fake.items[174] = {
        "id": 174,
        "category": 2,
        "status": 1,
        "title": "10X YNB",
        "metadata_decoded": {
            "extra_fields": {
                "Storage condition": {"type": "select", "value": "4"},
                "Sterilisation method": {"type": "select", "value": "Filter-sterilise"},
                "shelf_life_days": {"type": "number", "value": "365"},
                "physical_state": {"type": "select", "value": "Aqueous solution"},
                "h_statements": {"type": "select", "value": ["Not classified"]},
            }
        },
        "uploads": [{"id": 77, "real_name": "recipe.xlsx"}],
        "compounds_links": [{"id": 62}],
    }
    fake.procurement_requests.append(
        {
            "id": 19,
            "entity_id": 1219,
            "qty_ordered": 1,
            "qty_received": 0,
            "state": 20,
            "state_human": "Validated",
            "created_at": "2026-11-25 12:00:00",
            "body": "Atom Scientific #GPC7457-5X — Ordered on PO ASLAB-PO0001 (2026-11-25)",
        }
    )
    fake.upload_blobs[(174, 77)] = xlsx_bytes
    fake.templates[163] = {
        "id": 163,
        "state": 1,
        "category": 5,
        "title": "Solution Prep: 10X YNB",
        "metadata_decoded": {
            "extra_fields": {
                "containment_controls": {"value": ["Open bench"]},
            }
        },
        "steps": [
            {"id": 1, "ordering": 1, "body": "Dissolve YNB and salt in water."},
            {"id": 2, "ordering": 2, "body": "Filter-sterilise (0.22 µm) and store at 4 °C."},
        ],
    }

    # Add a second, opened bottle of vendor item #15 with a higher tag (#315) to verify Opened-first priority
    fake.items[18] = {
        "id": 18,
        "category": 4,
        "status": 1,
        "title": "BCH-099 — Ammonium chloride (opened)",
        "metadata_decoded": {
            "extra_fields": {
                "vendor_item": {"type": "items", "value": "15"},
                "apriltag_id": {"type": "number", "value": "315"},
                "container_state": {"type": "text", "value": "Out on bench"},
                "opened_date": {"type": "date", "value": "2026-11-20"},
                "expiry": {"type": "date", "value": "2027-06-01"},
                "storage_location": {"type": "text", "value": "Main Lab > General Shelving > Ambient Reagent Shelf"},
            }
        },
    }

    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)
    c = client(mod)

    # 1. List recipes
    lr = c.get("/api/media/recipes")
    assert lr.status_code == 200, lr.text
    ldata = lr.json()
    assert any(s["id"] == 174 and s["title"] == "10X YNB" for s in ldata["solutions"])

    # 2. Fetch recipe detail scaled to 250 mL -> 100 g/L * 0.25 = 25 g, prioritizes opened bottle #18 ahead of #17
    dr = c.get("/api/media/recipes/174?volume_ml=250")
    assert dr.status_code == 200, dr.text
    ddata = dr.json()
    assert ddata["target_volume_ml"] == 250.0
    assert len(ddata["ingredients"]) == 2
    ing = ddata["ingredients"][0]
    assert ing["target_amount"] == 25.0
    assert ing["in_stock"] is True
    assert ing["stock_bottles"][0]["item_id"] == 18
    assert ing["stock_bottles"][0]["is_opened"] is True
    assert any(b["item_id"] == 17 for b in ing["stock_bottles"])
    assert ddata["prep_template"]["id"] == 163
    assert len(ddata["prep_template"]["steps"]) == 2

    # 2b. Transitive propagation: BMGY (#171) -> 10X YNB (#174) -> flags missing Ammonium sulfate (#1219) with open PR#19
    bmgy_r = c.get("/api/media/recipes/171?volume_ml=1000")
    assert bmgy_r.status_code == 200, bmgy_r.text
    bdata = bmgy_r.json()
    ynb_row = bdata["ingredients"][0]
    assert ynb_row["source_kind"] == "solution"
    assert ynb_row["in_stock"] is False
    assert ynb_row["can_make_from_stock"] is False
    assert any(m["component"] == "Ammonium sulfate" and m["open_pr"]["id"] == 19 and m["open_pr"]["ordered_date"] == "2026-11-25" for m in ynb_row["missing_sub_ingredients"])
    assert any(m["component"] == "Ammonium sulfate" and m["parent_solution"] == "10X YNB" for m in bdata["missing_transitive_ingredients"])
    # Shelf life exposed on 10X YNB (#174)
    assert ddata["solution"]["shelf_life_days"] == 365
    assert ddata["solution"]["default_expiry"] != ""

    # 3. Register a new reusable vessel (VES-NNN) in pool 100..299
    vr = c.post(
        "/api/media/vessels/register",
        json={
            "vessel_type": "GL45 borosilicate bottle",
            "nominal_capacity_ml": 500,
            "tare_weight_g": "320.5",
            "apriltag_id": 120,
        },
    )
    assert vr.status_code == 200, vr.text
    vdata = vr.json()
    ves_id = vdata["item_id"]
    assert vdata["apriltag_id"] == 120
    assert fake.items[ves_id]["category"] == 16
    # Vessel labels should ONLY be AprilTag (2 copies), never Content+QR
    snap_after_ves = mod.anyio.run(mod.get_inventory_snapshot, True)
    ves_labels = mod.build_item_labels(snap_after_ves["by_item_id"][str(ves_id)], "NS")
    assert [l["kind"] for l in ves_labels] == ["apriltag"]
    assert ves_labels[0]["copies"] == 2

    # 4. COSHH/temperature check blocks storing 4 °C media on an RT shelf (storage_id=21)
    bad = c.post(
        "/api/media/complete",
        json={
            "solution_id": 174,
            "volume_ml": 250,
            "vessel_id": ves_id,
            "storage_id": 21,
            "expiry": "2027-01-03",
        },
    )
    assert bad.status_code == 400, bad.text
    assert "Temperature mismatch" in bad.json()["detail"]

    # 5. Complete media prep on valid 4 °C fridge shelf (storage_id=27) with optional photo
    tiny_png = "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\nfake").decode()
    ok = c.post(
        "/api/media/complete",
        json={
            "solution_id": 174,
            "volume_ml": 250,
            "vessel_id": ves_id,
            "storage_id": 27,
            "expiry": "2027-01-03",
            "notes": "Filtered cleanly",
            "photo_data_url": tiny_png,
            "ingredients": [
                {
                    "component": "Ammonium chloride",
                    "source_id": "item:15",
                    "target_amount": 25.0,
                    "unit": "g",
                    "actual_amount": "25.02",
                    "added": True,
                    "used_batch_id": 17,
                    "used_batch_code": "BCH-001",
                }
            ],
            "steps_completed": [
                {"ordering": 1, "body": "Dissolve YNB and salt in water.", "done": True},
                {"ordering": 2, "body": "Filter-sterilise (0.22 µm) and store at 4 °C.", "done": True},
            ],
        },
    )
    assert ok.status_code == 200, ok.text
    odata = ok.json()
    bid = odata["batch_id"]
    eid = odata["experiment_id"]
    assert odata["photo_uploaded"] is True
    assert 174 in fake.links[bid] and ves_id in fake.links[bid] and 17 in fake.links[bid]
    assert 62 in fake.compound_links[bid]
    assert len(fake.uploads[bid]) == 2  # scaled recipe.xlsx + prep_photo.jpg
    assert fake.items[ves_id]["metadata_decoded"]["extra_fields"]["vessel_state"]["value"] == "In use (holding batch)"
    # Experiment created from T#163 with both steps marked finished, links, and uploads
    assert fake.experiments[eid]["template_id"] == 163
    assert "25.02 g" in fake.experiments[eid]["body"]
    assert all(st["finished"] == 1 for st in fake.exp_steps[eid])
    assert bid in fake.exp_links[eid] and 174 in fake.exp_links[eid] and ves_id in fake.exp_links[eid] and 17 in fake.exp_links[eid]
    assert len(fake.exp_uploads[eid]) == 2  # scaled recipe.xlsx + prep_photo.jpg

    # Prepared media batch inside a reusable vessel prints ONLY changeable QR label (with EXP line!) when include_apriltag=False
    snap_after_prep = mod.anyio.run(mod.get_inventory_snapshot, True)
    batch_labels = mod.build_item_labels(snap_after_prep["by_item_id"][str(bid)], "NS", include_apriltag=False)
    assert [l["kind"] for l in batch_labels] == ["qr"]
    assert any(el.get("id") == "exp" and el.get("text") == "EXP 2027-01-03" for el in batch_labels[0]["design"]["elements"])

    # 6. Trying to reuse the occupied vessel without retiring fails with 400
    busy = c.post(
        "/api/media/complete",
        json={"solution_id": 174, "volume_ml": 250, "vessel_id": ves_id, "storage_id": 27},
    )
    assert busy.status_code == 400, busy.text
    assert "Retire the old batch" in busy.json()["detail"]

    # 7. Retire old batch frees the vessel
    ret = c.post(f"/api/media/vessels/{ves_id}/retire-batch")
    assert ret.status_code == 200, ret.text
    assert fake.items[bid]["status"] == 4
    assert fake.items[ves_id]["metadata_decoded"]["extra_fields"]["vessel_state"]["value"] == "Clean / available"


def test_dynamic_elab_schema_and_storage_location_ssot():
    """Verify team ID, category/template/status IDs, user initials, and storage locations are
    discovered dynamically from eLabFTW with no hardcoded IDs."""
    items = {
        901: {
            "id": 901,
            "category": 77,
            "status": 11,
            "title": "LOC-055 — Custom Acid Tub",
            "metadata_decoded": {
                "extra_fields": {
                    "storage_unit_id": {"value": "501"},
                    "full_path": {"value": "West Lab > Acid Cabinet > Custom Acid Tub"},
                    "apriltag_id": {"value": "55"},
                    "temperature": {"value": "RT"},
                    "allowed_classes": {"value": ["corrosive_acid_inorganic"]},
                    "forbidden_classes": {"value": ["corrosive_base", "flammable_liquid"]},
                    "locked": {"value": "on"},
                    "secondary_containment": {"value": "on"},
                }
            },
        },
        902: {
            "id": 902,
            "category": 44,
            "status": 11,
            "title": "BCH-042 — Hydrochloric acid 1 M (500 mL)",
            "metadata_decoded": {
                "extra_fields": {
                    "apriltag_id": {"value": "310"},
                    "Storage condition": {"value": "RT"},
                    "ghs_signal": {"value": "Danger"},
                    "h_statements": {"value": ["H290", "H314"]},
                    "chemical_type": {"value": "Acid"},
                    "organic_inorganic": {"value": "Inorganic"},
                    "storage_location": {"value": "West Lab > Acid Cabinet > Custom Acid Tub"},
                }
            },
        },
    }

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path.removeprefix("/api/v2")
        if path == "/users/me":
            return httpx.Response(200, json={"userid": 1, "team": 7, "email": "ada@example.org"})
        if path == "/users":
            return httpx.Response(
                200,
                json=[{"userid": 1, "email": "ada@example.org", "firstname": "Ada", "lastname": "Lovelace"}],
            )
        if path == "/teams/7/resources_categories":
            return httpx.Response(
                200,
                json=[
                    {"id": 44, "title": "batch"},
                    {"id": 66, "title": "vessel"},
                    {"id": 77, "title": "storage_location"},
                ],
            )
        if path == "/items_types":
            return httpx.Response(
                200,
                json=[
                    {"id": 104, "category": 44, "title": "batch_template"},
                    {"id": 166, "category": 66, "title": "vessel_template"},
                    {"id": 177, "category": 77, "title": "storage_location_template"},
                ],
            )
        if path == "/teams/7/items_status":
            return httpx.Response(
                200,
                json=[
                    {"id": 11, "title": "Verified / In Place"},
                    {"id": 33, "title": "Discrepancy / Missing"},
                ],
            )
        if path == "/items":
            cat = int(req.url.params.get("cat", "0"))
            return httpx.Response(200, json=[it for it in items.values() if it["category"] == cat])
        return httpx.Response(200, json=[])

    mod = load({
        "INVENTORY_DEV_EMAIL": "ada@example.org",
        "INVENTORY_ELAB_URL": "https://elab.example.org",
        "INVENTORY_ELAB_API_KEY": "fake-key",
    })
    mod._transport = httpx.MockTransport(handler)
    c = client(mod)

    boot = c.get("/api/bootstrap?refresh=1").json()
    assert boot["live_source"] is True
    assert mod._team_id() == 7
    assert mod._cat("batch") == 44
    assert mod._tpl("batch") == 104
    assert mod._cat("storage_location") == 77
    assert mod._status("verified") == 11
    assert mod._status("discrepancy") == 33
    assert mod.initials_for_email("ada@example.org") == "AL"
    # Storage location #55 came from eLabFTW item #901, not a static JSON file
    assert "55" in boot["tags"]
    assert boot["tags"]["55"]["storage_id"] == 501
    assert boot["tags"]["55"]["full_path"] == "West Lab > Acid Cabinet > Custom Acid Tub"
    assert boot["tags"]["55"]["elab_url"] == "https://elab.example.org/database.php?mode=view&id=901"
    # Batch #310 resolved against the dynamically loaded shelf #501
    assert boot["tags"]["310"]["current_storage_id"] == 501
    assert boot["tags"]["310"]["home_valid"] is True


def test_receive_multi_image_and_video_extract_archive_and_elab_attachments():
    import tempfile

    archive_dir = tempfile.mkdtemp(prefix="nventory-multimedia-")
    try:
        fake = FakeElab()
        mod = load({
            "INVENTORY_DEV_EMAIL": "user@example.org",
            "INVENTORY_ELAB_API_KEY": "fake-elab",
            "INVENTORY_LITELLM_API_KEY": "fake-llm-key",
            "INVENTORY_ARCHIVE_DIR": archive_dir,
        })
        mod._transport = httpx.MockTransport(fake.handler)

        captured_llm: dict[str, Any] = {}

        def llm_handler(req: httpx.Request) -> httpx.Response:
            captured_llm["body"] = json.loads(req.content)
            content = json.dumps({
                "substance_name": "Ammonium chloride",
                "supplier": "Sigma-Aldrich",
                "catalog_number": "A9434",
                "lot_number": "LOT-MULTI-42",
                "quantity_value": "500",
                "quantity_unit": "g",
                "expiry": "2029-03-15",
                "storage_temp": "RT",
                "ghs_signal": "Warning",
                "h_statements": ["H302", "H319"],
                "matched_vendor_item_id": 15,
                "notes": "Front + back + video scan",
            })
            return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": content}}]})

        mod._llm_transport = httpx.MockTransport(llm_handler)
        c = client(mod)

        img1 = "data:image/jpeg;base64,/9j/4AAQSkZJRg=="
        img2 = "data:image/png;base64,iVBORw0KGgo="
        vid1 = "data:video/mp4;base64,AAAAIGZ0eXBpc29t"
        vid_webm = "data:video/webm;codecs=vp8,opus;base64,GkXfo59ChoEBQveBAULygQ=="

        # Validation checks
        assert c.post("/api/receive/extract", json={"media_data_urls": []}).status_code == 400
        assert c.post("/api/receive/extract", json={"media_data_urls": "not-a-list"}).status_code == 400
        assert c.post("/api/receive/extract", json={"media_data_urls": ["data:application/pdf;base64,AQID"]}).status_code == 400
        assert c.post("/api/receive/extract", json={"media_data_urls": [img1] * 11}).status_code == 400

        # Multi-media extraction (2 photos + 1 video)
        r_ext = c.post("/api/receive/extract", json={"media_data_urls": [img1, img2, vid1]})
        assert r_ext.status_code == 200, r_ext.text
        ext_data = r_ext.json()
        assert ext_data["extracted"]["lot_number"] == "LOT-MULTI-42"

        user_content = captured_llm["body"]["messages"][1]["content"]
        assert user_content[0]["type"] == "text"
        media_parts = [p["image_url"]["url"] for p in user_content[1:]]
        assert media_parts == [img1, img2, vid1]

        # Local archive stores all 3 media files with sequential names + result.json metadata
        archived_names = sorted(p.name for p in Path(archive_dir).rglob("*") if p.is_file())
        assert archived_names == ["photo_1.jpg", "photo_2.png", "result.json", "video.mp4"], archived_names
        rec = json.loads(next(Path(archive_dir).rglob("result.json")).read_text())
        assert rec["media_count"] == 3
        assert rec["media_types"] == ["image/jpeg", "image/png", "video/mp4"]

        # Create a 2-bottle batch and confirm all 3 media items attach to every created bottle in eLabFTW
        r_create = c.post(
            "/api/receive/create-batch",
            json={
                "substance_name": "Ammonium chloride",
                "quantity_value": "500",
                "quantity_unit": "g",
                "lot_number": "LOT-MULTI-42",
                "expiry": "2029-03-15",
                "storage_id": 21,
                "vendor_item_id": 15,
                "apriltag_id": 301,
                "bottle_count": 2,
                "media_data_urls": [img1, img2, vid1],
            },
        )
        assert r_create.status_code == 200, r_create.text
        created = r_create.json()
        assert created["photo_uploaded"] is True
        assert created["attachments_uploaded"] == 3
        assert created["attachments_total"] == 3
        assert len(created["created_batches"]) == 2

        for b in created["created_batches"]:
            bid = b["item_id"]
            assert len(fake.uploads[bid]) == 3
            bodies = [raw.decode("latin1") for raw in fake.upload_requests[bid]]
            assert 'filename="arrival_photo_1.jpg"' in bodies[0] and "image/jpeg" in bodies[0]
            assert 'filename="arrival_photo_2.png"' in bodies[1] and "image/png" in bodies[1]
            assert 'filename="arrival_video.mp4"' in bodies[2] and "video/mp4" in bodies[2]

        # Video with codec parameters (e.g. MediaRecorder webm) maps cleanly to .webm
        r_webm = c.post(
            "/api/receive/create-batch",
            json={
                "substance_name": "Ammonium chloride",
                "quantity_value": "500",
                "quantity_unit": "g",
                "storage_id": 21,
                "vendor_item_id": 15,
                "media_data_urls": [vid_webm],
            },
        )
        assert r_webm.status_code == 200, r_webm.text
        webm_bid = r_webm.json()["item_id"]
        assert r_webm.json()["attachments_uploaded"] == 1
        webm_body = fake.upload_requests[webm_bid][0].decode("latin1")
        assert 'filename="arrival_video.webm"' in webm_body and "video/webm" in webm_body
    finally:
        shutil.rmtree(archive_dir, ignore_errors=True)


def test_extended_list_sync_fetches_items_links_for_batches_without_vendor_field():
    fake = FakeElab()
    # Add a batch linked to vendor item #15 ONLY via items_links (no vendor_item extra_field),
    # matching real eLabFTW where GET /items?extended=1 omits items_links.
    fake.items[2050] = {
        "id": 2050,
        "category": 4,
        "title": "BCH-050 — Ammonium chloride (500 g)",
        "status": 1,
        "metadata_decoded": {
            "extra_fields": {
                "apriltag_id": {"type": "text", "value": "350"},
                "container_state": {"type": "select", "value": "In cabinet / location"},
                "storage_location": {"type": "text", "value": "Main Lab > General Shelving > Reagent Shelf A"},
            }
        },
    }
    fake.links[2050] = [15]

    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)

    snap = mod.anyio.run(mod.get_inventory_snapshot, True)
    rec = snap["by_item_id"]["2050"]
    assert rec["governing_id"] == 15, f"expected governing_id=15 from items_links, got {rec['governing_id']}"
    kind, src_iid, bottles = mod._resolve_stock_bottles_for_source(snap, "item:15")
    assert kind == "vendor_item" and src_iid == 15
    assert any(b["item_id"] == 2050 for b in bottles), f"batch 2050 missing from resolved stock: {bottles}"


def test_labels_cli_and_sheet_generation():
    import labels

    svg = labels.render_tag36h11_svg(50)
    assert svg.startswith("<svg ") and "viewBox=\"0 0 10 10\"" in svg

    png = labels.render_apriltag_png_bytes(50, target_px=128)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")

    sheet = labels.render_tag36h11_sheet_svg([50, 51, 52], cols=3)
    assert "#050" in sheet and "#052" in sheet

    z = labels.build_apriltag_label(50)
    assert z["width_mm"] == 32.0 and z["height_mm"] == 12.0


def test_media_prep_idempotency_and_scan_ui():
    """Repeated /api/media/complete calls with the same idempotency_key must not create duplicate
    batches or increment BCH-NNN, and the Media Prep scanner UI must read det.tag_id (not det.id)."""
    fake = FakeElab()
    fake.items[174] = {
        "id": 174,
        "category": 2,
        "status": 1,
        "title": "10X YNB",
        "metadata_decoded": {
            "extra_fields": {
                "Storage condition": {"type": "select", "value": "4"},
                "Sterilisation method": {"type": "select", "value": "Filter-sterilise"},
                "physical_state": {"type": "select", "value": "Aqueous solution"},
                "h_statements": {"type": "select", "value": ["Not classified"]},
            }
        },
        "uploads": [],
    }
    mod = load({"INVENTORY_DEV_EMAIL": "user@example.org", "INVENTORY_ELAB_API_KEY": "fake-elab"})
    mod._transport = httpx.MockTransport(fake.handler)
    mod._MEDIA_COMPLETE_CACHE.clear()
    mod._MEDIA_COMPLETE_INFLIGHT.clear()
    c = client(mod)

    payload = {
        "idempotency_key": "test-media-submit-key-001",
        "solution_id": 174,
        "volume_ml": 250,
        "storage_id": 27,
        "expiry": "2027-01-03",
    }
    r1 = c.post("/api/media/complete", json=payload)
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1.get("deduplicated") is None
    items_after_first = len(fake.items)
    exps_after_first = len(fake.experiments)

    # Re-submitting with the same idempotency_key returns the same batch without incrementing
    r2 = c.post("/api/media/complete", json=payload)
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2.get("deduplicated") is True
    assert d2["batch_id"] == d1["batch_id"]
    assert d2["batch_code"] == d1["batch_code"]
    assert d2["experiment_id"] == d1["experiment_id"]
    assert len(fake.items) == items_after_first
    assert len(fake.experiments) == exps_after_first

    # A fresh idempotency_key creates the next batch
    r3 = c.post("/api/media/complete", json={**payload, "idempotency_key": "test-media-submit-key-002"})
    assert r3.status_code == 200, r3.text
    d3 = r3.json()
    assert d3["batch_id"] != d1["batch_id"]
    assert d3["batch_code"] != d1["batch_code"]
    assert len(fake.items) == items_after_first + 1

    # Verify Media Prep scanner UI reads det.tag_id, scales cx/cy, matches SRC_W/SRC_H, and locks submit
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert 'id="mediaCanvas" width="760" height="570"' in html
    assert "Number(det.id)" not in html
    assert "Number(det.tag_id)" in html
    assert "(det.cx || 0.5) * SRC_W" in html
    assert "setMediaSubmitLocked(true)" in html
    assert "idempotency_key: MEDIA_SUBMISSION_TOKEN" in html


if __name__ == "__main__":
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"  ok  {name}")
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print(f"FAIL  {name}: {exc}")
    sys.exit(1 if failed else 0)
