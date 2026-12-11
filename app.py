"""Mobile AprilTag AR inventory scanner for eLabFTW, optionally served behind Cloudflare Access.

Reads tag36h11 AprilTags (0..586) on lab chemical/solution bottles, reusable vessels,
equipment, and shelf/tub reference labels:
  - 1..49    : Equipment assets (e.g. EQ-NN)
  - 50..99   : Storage unit shelves, COSHH tubs, fridges & drip trays
  - 100..299 : Reusable borosilicate vessels & carboys (VES-NNN),
               automatically resolved to the active solution batch (BCH-NNN) inside
  - 300..586 : Single-use chemical & batch containers (CHE-NNN / BCH-NNN)

Category IDs, template IDs, status IDs, user initials, and storage locations are
discovered dynamically from eLabFTW so eLabFTW remains the single source of truth.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import html
import io
import json
import logging
import math
import os
import re
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

import anyio
import anyio.to_thread
import httpx
import jwt
import openpyxl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from labels import (
    APRILTAG_CODES,
    APRILTAG_DATA,
    GHS_PICTOGRAMS,
    GHS_PLAIN_WORDS,
    build_apriltag_label,
    build_content_qr_label,
    build_ghs_hazard_label,
    build_item_labels as _build_item_labels_impl,
    decode_tag36h11_bits,
    encode_greyscale_png,
    h_codes_to_ghs_pictograms,
    h_codes_to_ghs_words,
    render_apriltag_png_data_url,
    render_tag36h11_svg,
    rotate_bits_36,
    short_display_title,
    truncate_clean,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
logger = logging.getLogger("nventory")
logging.getLogger("httpx").setLevel(logging.WARNING)

ROOT = Path(__file__).parent
STATIC = ROOT / "static"
DATA = ROOT / "data"
EXAMPLES = ROOT / "examples"

APP_TITLE = os.environ.get("INVENTORY_APP_TITLE", "nventory").strip() or "nventory"
CUSTOM_LOGO_PATH = os.environ.get("INVENTORY_LOGO_PATH", "").strip()
EQUIPMENT_PREFIX = os.environ.get("INVENTORY_EQUIPMENT_PREFIX", "EQ").strip().rstrip("-") or "EQ"

# --- Tag36h11 Pool Ranges (0..586) ------------------------------------------------------------

POOL_EQUIPMENT = (1, 49)
POOL_LOCATION = (50, 99)
POOL_VESSEL = (100, 299)
POOL_CHEMICAL = (300, 586)

STORAGE_UNITS: list[dict[str, Any]] = []
STORAGE_BY_ID: dict[int, dict[str, Any]] = {}
STORAGE_BY_PATH: dict[str, dict[str, Any]] = {}
STORAGE_BY_TAG: dict[int, dict[str, Any]] = {}


def _set_storage_units(units: list[dict[str, Any]]) -> None:
    """Replace the in-memory storage unit index tables from a list of unit dicts."""
    STORAGE_UNITS.clear()
    STORAGE_UNITS.extend(units)
    STORAGE_BY_ID.clear()
    STORAGE_BY_PATH.clear()
    STORAGE_BY_TAG.clear()
    for u in STORAGE_UNITS:
        uid = int(u["id"])
        STORAGE_BY_ID[uid] = u
        STORAGE_BY_PATH[str(u["full_path"])] = u
        if u.get("capacity") != 0 and u.get("apriltag_id") is not None:
            STORAGE_BY_TAG[int(u["apriltag_id"])] = u


def _load_fallback_storage_policy() -> list[dict[str, Any]]:
    """Load storage locations from INVENTORY_STORAGE_POLICY_PATH or the bundled example file."""
    candidates = [
        Path(os.environ["INVENTORY_STORAGE_POLICY_PATH"])
        if os.environ.get("INVENTORY_STORAGE_POLICY_PATH", "").strip()
        else None,
        EXAMPLES / "storage_locations_policy.example.json",
    ]
    for path in candidates:
        if path and path.is_file():
            raw = json.loads(path.read_text())
            return list(raw.get("units", []))
    return []


_set_storage_units(_load_fallback_storage_policy())

# --- Cloudflare Access gate -------------------------------------------------------------------

TEAM_DOMAIN = os.environ.get("INVENTORY_ACCESS_TEAM_DOMAIN", "").rstrip("/")
AUD = os.environ.get("INVENTORY_ACCESS_AUD", "")
ARMED = bool(TEAM_DOMAIN and AUD)
# Local development only. Refused on Cloud Run, where K_SERVICE is always set.
DEV_EMAIL = os.environ.get("INVENTORY_DEV_EMAIL", "") if not os.environ.get("K_SERVICE") else ""

_jwks = jwt.PyJWKClient(f"{TEAM_DOMAIN}/cdn-cgi/access/certs", cache_keys=True) if ARMED else None


def verify(assertion: str) -> str:
    """Return the caller's email from a verified Access assertion, or raise."""
    if not ARMED:
        raise PermissionError("Access gate is not configured on this server, so nothing is let through.")
    if not assertion:
        raise PermissionError("No Cloudflare Access assertion on this request.")
    key = _jwks.get_signing_key_from_jwt(assertion)
    claims = jwt.decode(
        assertion,
        key.key,
        algorithms=["RS256"],
        audience=AUD,
        issuer=TEAM_DOMAIN,
        options={"require": ["exp", "iat", "aud", "iss"]},
    )
    email = claims.get("email")
    if not email:
        raise PermissionError("Access assertion carried no email claim.")
    return email.lower()


async def _send_json(send, status: int, body: dict) -> None:
    payload = json.dumps(body).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode()),
                (b"cache-control", b"private, no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})


class AccessGate:
    """Refuse every HTTP request without a valid Access assertion, failing closed when unconfigured.

    GET /livez is the one open path and reports only whether the gate is armed.
    The verified email is put in `scope["state"]["email"]` for the app.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["path"] == "/livez" and scope["method"] == "GET":
            return await _send_json(send, 200, {"ok": True, "access_enforced": ARMED})

        headers = dict(scope.get("headers") or [])
        if DEV_EMAIL and not ARMED:
            email = headers.get(b"x-dev-email", DEV_EMAIL.encode()).decode().lower()
        else:
            assertion = headers.get(b"cf-access-jwt-assertion", b"").decode()
            try:
                email = await anyio.to_thread.run_sync(verify, assertion)
            except Exception as e:  # noqa: BLE001
                logger.warning("refused %s %s: %s: %s", scope["method"], scope["path"], type(e).__name__, e)
                return await _send_json(send, 403, {"detail": f"Forbidden: {e}"})

        scope.setdefault("state", {})["email"] = email
        return await self.app(scope, receive, send)


def display_name(email: str) -> str:
    local = email.split("@", 1)[0]
    return " ".join(p.capitalize() for p in local.replace("_", ".").replace("-", ".").split(".") if p)


# --- COSHH & Storage Policy Classification Engine ---------------------------------------------

CLASS_LABELS = {
    "flammable_liquid": "Flammables Cabinet (Locked)",
    "oxidiser": "COSHH Cabinet — Oxidisers & Disinfectants",
    "cmr_toxic_acid_sensitive": "COSHH Cabinet — CMRs, Acute Toxics & Acid-Sensitive Salts",
    "corrosive_acid_organic": "COSHH Cabinet — Organic Acids & Halocarbons",
    "corrosive_acid_inorganic": "COSHH Cabinet — Inorganic Mineral Acids",
    "corrosive_base": "COSHH Cabinet — Corrosive Bases & Alkalis",
    "trace_metals_irritants": "COSHH Cabinet — Trace Metal Salts, Irritants & Surfactants",
    "general_nonhaz": "General Shelving (Ambient RT, Non-Hazardous)",
    "cold_4_nonhaz": "+4 °C Fridge — Cold Media, Buffers & Pre-Cast Gels",
    "cold_4_hazardous": "+4 °C Fridge — Cold Hazardous & Volatile-Component Tub",
    "cold_20_nonhaz": "-20 °C Freezer — Molecular Biology Enzymes & Kits",
    "cold_20_dna": "-20 °C Freezer — DNA & Primer Boxes",
    "cold_20_hazardous": "-20 °C Freezer — Cold Hazardous & Antibiotic Tub",
    "cold_80_strain": "-80 °C ULT Freezer — Culture Collection Glycerol Stocks",
    "compressed_gas": "Gas Cylinder Restraint Bracket (Chained Upright)",
}


def _find_default_storage_id(req_class: str, name_hints: tuple[str, ...] = ()) -> int:
    """Pick the best matching leaf storage unit ID for a COSHH class from live STORAGE_UNITS."""
    candidates = [
        u for u in STORAGE_UNITS
        if u.get("capacity") != 0 and req_class in (u.get("allowed_classes") or [])
    ]
    if candidates and name_hints:
        for hint in name_hints:
            hl = hint.lower()
            for u in candidates:
                if hl in str(u.get("full_path") or "").lower() or hl in str(u.get("name") or "").lower():
                    return int(u["id"])
    if candidates:
        return int(candidates[0]["id"])
    leaf = next((u for u in STORAGE_UNITS if u.get("capacity") != 0), None)
    return int(leaf["id"]) if leaf else 0


def short_location_name(full_path: str) -> str:
    if not full_path:
        return "Unassigned"
    parts = [p.strip() for p in full_path.split(">") if p.strip()]
    if len(parts) >= 2:
        parent = parts[-2]
        leaf = re.sub(r"\s*\(Secondary Containment\)", "", parts[-1]).strip()
        if "General Shelving" in parent:
            parent = parts[0]
        elif "COSHH" in parent:
            parent = "COSHH Cabinet"
        elif "Flammables" in parent:
            parent = "Flammables Cabinet"
        elif "+4 °C Fridge" in parent:
            parent = "+4 °C Fridge"
        elif "-20 °C Freezer" in parent:
            parent = "-20 °C Freezer"
        elif "-80 °C" in parent:
            parent = "-80 °C Freezer"
        return f"{parent} › {leaf}"
    return parts[-1]


def classify_governing_profile(
    item_title: str,
    cat_id: int,
    gov_title: str,
    gef: dict[str, Any],
) -> dict[str, Any]:
    """Determine required temperature, COSHH class, hazards, PPE, and allowed storage units."""
    req_temp = str(gef.get("Storage condition", {}).get("value") or "RT").strip()
    signal = str(gef.get("ghs_signal", {}).get("value") or "None").strip()
    raw_h = gef.get("h_statements", {}).get("value") or []
    if isinstance(raw_h, str):
        raw_h = [raw_h]
    h_codes = [str(c) for c in raw_h if c and c != "Not classified"]
    h_set = set(h_codes)

    raw_sp = gef.get("special_checks", {}).get("value") or []
    if isinstance(raw_sp, str):
        raw_sp = [raw_sp]
    special = [str(s) for s in raw_sp if s and s != "None"]

    chem_type = str(gef.get("chemical_type", {}).get("value") or "").strip()
    org_inorg = str(gef.get("organic_inorganic", {}).get("value") or "").strip()
    phys_state = str(gef.get("physical_state", {}).get("value") or "").strip()
    h_score = str(gef.get("health_hazard_h", {}).get("value") or "1").strip()
    glove = str(gef.get("glove_type", {}).get("value") or "Nitrile (>=0.11 mm, EN 374)").strip()
    eye = str(gef.get("eye_protection", {}).get("value") or "Safety glasses (EN 166)").strip()

    name_hints: tuple[str, ...] = ()
    if cat_id == _cat("strain") or req_temp == "-80":
        req_temp = "-80"
        req_class = "cold_80_strain"
    elif cat_id in (_cat("lssdna"), _cat("cdsdna"), _cat("ldsdna")):
        req_temp = "-20"
        req_class = "cold_20_dna"
        name_hints = ("primer",) if cat_id == _cat("lssdna") else ("plasmid", "dna")
    elif phys_state == "Compressed gas":
        req_temp = "RT"
        req_class = "compressed_gas"
    elif req_temp == "-20":
        if signal != "None" or h_set or h_score in ("2", "3"):
            req_class = "cold_20_hazardous"
        else:
            req_class = "cold_20_nonhaz"
    elif req_temp == "4":
        if signal != "None" or h_set or h_score in ("2", "3"):
            req_class = "cold_4_hazardous"
        else:
            req_class = "cold_4_nonhaz"
    else:
        req_temp = "RT"
        cmr_toxic_codes = {
            "H300", "H301", "H310", "H330",
            "H340", "H341", "H350", "H351",
            "H360", "H360F", "H360FD", "H361", "H361f", "H362",
            "EUH031", "EUH032",
        }
        trace_metal_codes = {"H228", "H314", "H318", "H372", "H400", "H410", "H411"}

        if bool(h_set & {"H225", "H226"}) or chem_type == "Solvent (alcohol)":
            req_class = "flammable_liquid"
            name_hints = ("bottom sump", "winchester")
        elif bool(h_set & {"H271", "H272"}) or (
            (chem_type == "Disinfectant" or "virkon" in gov_title.lower() or "persulfate" in gov_title.lower())
            and signal != "None"
        ):
            req_class = "oxidiser"
        elif bool(h_set & cmr_toxic_codes):
            req_class = "cmr_toxic_acid_sensitive"
        elif (
            chem_type.startswith("Acid")
            or any(w in gov_title for w in ("H2SO4", "H3PO4", "Hydrochloric acid", "TFA", "Trifluoroacetic"))
        ) and signal != "None":
            if org_inorg == "Organic" or chem_type == "Acid (organic)" or "TFA" in gov_title or "Trifluoroacetic" in gov_title:
                req_class = "corrosive_acid_organic"
            else:
                req_class = "corrosive_acid_inorganic"
        elif (
            chem_type == "Base"
            or ("H314" in h_set and any(w in gov_title.lower() for w in ("naoh", "koh", "hydroxide", "ammonia")))
        ) and signal != "None":
            req_class = "corrosive_base"
        elif bool(h_set & trace_metal_codes) or (chem_type == "Salt (trace metal)" and signal != "None"):
            req_class = "trace_metals_irritants"
        else:
            req_class = "general_nonhaz"
            if not chem_type or chem_type == "Prepared Media / Buffer":
                name_hints = ("prepared media", "media & buffers")
            elif chem_type in ("Biological material", "Vitamin", "Salt (buffer)"):
                name_hints = ("shelf b", "complex media", "buffers")
            else:
                name_hints = ("ambient", "reagent shelf a", "reagent shelf")

    default_sid = _find_default_storage_id(req_class, name_hints)

    allowed_units = [
        u for u in STORAGE_UNITS if req_class in (u.get("allowed_classes") or []) or "transient_fume_hood" in (u.get("allowed_classes") or [])
    ]
    default_unit = STORAGE_BY_ID.get(default_sid, {})
    return {
        "governing_title": gov_title or item_title,
        "req_temp": req_temp,
        "req_class": req_class,
        "class_label": CLASS_LABELS.get(req_class, req_class),
        "ghs_signal": signal,
        "h_statements": h_codes,
        "ghs_words": h_codes_to_ghs_words(h_codes),
        "special_checks": special,
        "glove_type": glove,
        "eye_protection": eye,
        "default_storage_id": default_sid,
        "default_storage_path": str(default_unit.get("full_path") or ""),
        "default_storage_short": short_location_name(str(default_unit.get("full_path") or "")),
        "default_storage_tag_id": default_unit.get("apriltag_id"),
        "allowed_storage_ids": [int(u["id"]) for u in allowed_units],
    }


def validate_storage_assignment(profile: dict[str, Any], unit: dict[str, Any], item_title: str = "") -> tuple[bool, list[str]]:
    """Validate whether a target storage_unit is safe and appropriate for an item's profile."""
    errors: list[str] = []
    fp = str(unit.get("full_path") or unit.get("name") or "")
    cap = unit.get("capacity")
    unit_temp = str(unit.get("temperature") or "")
    allowed = set(unit.get("allowed_classes") or [])
    forbidden = set(unit.get("forbidden_classes") or [])

    req_temp = profile["req_temp"]
    req_class = profile["req_class"]
    h_set = set(profile["h_statements"])
    title = item_title or profile.get("governing_title") or "Bottle"

    if cap == 0:
        errors.append(f"'{fp}' is a parent room/cabinet container; pick a specific shelf or tub inside it.")
        return False, errors

    # Transient dispensing in fume cupboard is permitted for active work
    if "transient_fume_hood" in allowed:
        return True, []

    if (h_set & {"H225", "H226"} or req_class == "flammable_liquid") and unit_temp in ("4", "-20", "-80") and not unit.get("atex_spark_safe"):
        errors.append(
            f"CRITICAL DSEAR VIOLATION: Flammable liquid '{title}' cannot be stored in non-spark-safe cold storage '{short_location_name(fp)}' ({unit_temp} °C)."
        )

    if unit_temp and unit_temp != req_temp:
        errors.append(
            f"Temperature mismatch: requires {req_temp} °C storage, but '{short_location_name(fp)}' is at {unit_temp} °C."
        )

    if req_class in ("corrosive_acid_inorganic", "corrosive_acid_organic") and "corrosive_base" in allowed and "corrosive_acid_inorganic" not in allowed:
        errors.append(
            f"CRITICAL COSHH INCOMPATIBILITY: Acid '{title}' cannot be placed in Base/Alkali location '{short_location_name(fp)}' (violent exothermic reaction risk)."
        )
    if req_class == "corrosive_base" and ("corrosive_acid_inorganic" in allowed or "corrosive_acid_organic" in allowed) and "corrosive_base" not in allowed:
        errors.append(
            f"CRITICAL COSHH INCOMPATIBILITY: Base/Alkali '{title}' cannot be placed in Acid location '{short_location_name(fp)}' (violent exothermic reaction risk)."
        )

    if req_class == "corrosive_acid_organic" and "corrosive_acid_inorganic" in allowed and "corrosive_acid_organic" not in allowed:
        errors.append(
            f"COSHH INCOMPATIBILITY: Organic acid '{title}' belongs in Tub 4 (Organic Acids), separate from mineral acids in '{short_location_name(fp)}'."
        )

    if req_class == "oxidiser" and "oxidiser" not in allowed:
        errors.append(
            f"COSHH INCOMPATIBILITY: Oxidiser/Disinfectant '{title}' must be isolated in Tub 2 (Oxidisers & Disinfectants), never in '{short_location_name(fp)}'."
        )

    if req_class in (
        "flammable_liquid",
        "oxidiser",
        "cmr_toxic_acid_sensitive",
        "corrosive_acid_organic",
        "corrosive_acid_inorganic",
        "corrosive_base",
        "trace_metals_irritants",
    ) and "general_nonhaz" in allowed and req_class not in allowed:
        errors.append(
            f"COSHH CONTAINMENT VIOLATION: Hazardous reagent '{title}' (requires {profile['class_label']}) cannot sit on open non-hazardous shelf '{short_location_name(fp)}'."
        )

    if req_class in ("cold_4_hazardous", "cold_20_hazardous") and not unit.get("secondary_containment"):
        errors.append(
            f"COLD CONTAINMENT VIOLATION: Hazardous cold stock '{title}' requires secondary containment tub ('{profile['default_storage_short']}'), not open shelf '{short_location_name(fp)}'."
        )

    if not errors and (req_class in forbidden or req_class not in allowed):
        errors.append(
            f"Storage class mismatch: requires '{profile['class_label']}', which is not permitted at '{short_location_name(fp)}'."
        )

    return len(errors) == 0, errors


# --- eLabFTW Client, Dynamic Schema Discovery & Live Inventory Cache --------------------------

_RAW_ELAB_URL = os.environ.get("INVENTORY_ELAB_URL", os.environ.get("ELABFTW_URL", "")).strip().rstrip("/")
ELAB_WEB_URL = _RAW_ELAB_URL[: -len("/api/v2")] if _RAW_ELAB_URL.endswith("/api/v2") else _RAW_ELAB_URL
ELAB_URL = f"{ELAB_WEB_URL}/api/v2" if ELAB_WEB_URL else ""
ELAB_API_KEY = os.environ.get("INVENTORY_ELAB_API_KEY", os.environ.get("ELABFTW_API_KEY", "")).strip()
CACHE_TTL = 300.0
_transport: httpx.AsyncBaseTransport | None = None  # tests swap in a MockTransport

_SNAPSHOT_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_REFRESH_IN_FLIGHT = False

# Dynamic eLabFTW schema (populated from /users/me, /users, /resources_categories, /items_types, /items_status)
_DEFAULT_CATS: dict[str, int | None] = {
    "strain": 1,
    "solutions": 2,
    "batch": 4,
    "aliquot": 5,
    "lssdna": 6,
    "cdsdna": 7,
    "ldsdna": 8,
    "chemical": 9,
    "vendor": 10,
    "vendor_item": 11,
    "equipment": 15,
    "vessel": 16,
    "storage_location": None,
}
_DEFAULT_TPLS: dict[str, int] = {
    "batch": 4,
    "chemical": 19,
    "equipment": 73,
    "vessel": 74,
}
_DEFAULT_STATUSES: dict[str, int] = {
    "verified": 1,
    "unverified": 2,
    "discrepancy": 3,
    "archived": 4,
}
_CAT_ALIASES: dict[str, tuple[str, ...]] = {
    "strain": ("strain", "strains"),
    "solutions": ("solutions", "solution", "media", "recipes"),
    "batch": ("batch", "batches"),
    "aliquot": ("aliquot", "aliquots"),
    "lssdna": ("lssdna", "oligos", "primers"),
    "cdsdna": ("cdsdna", "plasmids"),
    "ldsdna": ("ldsdna", "dna fragments"),
    "chemical": ("chemical", "chemicals"),
    "vendor": ("vendor", "vendors", "supplier", "suppliers"),
    "vendor_item": ("vendor item", "vendor_item", "vendor items", "catalog", "sku"),
    "equipment": ("equipment", "instrument", "instruments"),
    "vessel": ("vessel", "vessels", "bottle", "bottles"),
    "storage_location": ("storage_location", "storage location", "storage locations", "location", "locations"),
}

_SCHEMA: dict[str, Any] = {
    "discovered": False,
    "team_id": int(os.environ.get("INVENTORY_ELAB_TEAM_ID", "1") or "1"),
    "categories": dict(_DEFAULT_CATS),
    "templates": dict(_DEFAULT_TPLS),
    "statuses": dict(_DEFAULT_STATUSES),
    "user_initials": {},
}

# Apply explicit env overrides (e.g. INVENTORY_CAT_BATCH=4, INVENTORY_TPL_VESSEL=74)
for _role in list(_DEFAULT_CATS):
    _ev = os.environ.get(f"INVENTORY_CAT_{_role.upper()}", "").strip()
    if _ev.isdigit():
        _SCHEMA["categories"][_role] = int(_ev)
for _role in list(_DEFAULT_TPLS):
    _ev = os.environ.get(f"INVENTORY_TPL_{_role.upper()}", "").strip()
    if _ev.isdigit():
        _SCHEMA["templates"][_role] = int(_ev)


def _cat(role: str) -> int | None:
    return _SCHEMA["categories"].get(role)


def _tpl(role: str) -> int:
    val = _SCHEMA["templates"].get(role)
    if val is not None:
        return int(val)
    cid = _cat(role)
    return int(cid) if cid is not None else int(_DEFAULT_TPLS.get(role, 0))


def _status(role: str) -> int:
    return int(_SCHEMA["statuses"].get(role, _DEFAULT_STATUSES.get(role, 1)))


def _team_id() -> int:
    return int(_SCHEMA.get("team_id") or 1)


def _elab_item_url(item_id: int) -> str:
    return f"{ELAB_WEB_URL}/database.php?mode=view&id={item_id}" if ELAB_WEB_URL else f"#item-{item_id}"


def _elab_exp_url(exp_id: int) -> str:
    return f"{ELAB_WEB_URL}/experiments.php?mode=view&id={exp_id}" if ELAB_WEB_URL else f"#exp-{exp_id}"


def _elab_search_url(query: str) -> str:
    q = urllib.parse.quote_plus(query)
    return f"{ELAB_WEB_URL}/database.php?q={q}" if ELAB_WEB_URL else f"#search-{q}"


def _initials_from_user_record(u: dict[str, Any]) -> str:
    explicit = str(u.get("initials") or "").strip().upper()
    if explicit:
        return explicit
    fn = str(u.get("firstname") or "").strip()
    ln = str(u.get("lastname") or "").strip()
    if fn and ln:
        last_word = ln.split()[-1]
        return (fn[0] + last_word[0]).upper()
    if fn:
        return fn[:2].upper()
    return ""


async def _discover_elab_schema(c: httpx.AsyncClient) -> None:
    """Discover team_id, user initials, category/template IDs, and status IDs from eLabFTW."""
    team_override = os.environ.get("INVENTORY_ELAB_TEAM_ID", "").strip()
    if team_override.isdigit():
        _SCHEMA["team_id"] = int(team_override)
    else:
        try:
            r_me = await c.get("/users/me")
            if r_me.status_code == 200 and isinstance(r_me.json(), dict):
                me_data = r_me.json()
                if me_data.get("team"):
                    _SCHEMA["team_id"] = int(me_data["team"])
        except Exception:  # noqa: BLE001
            pass

    tid = _team_id()
    cats_raw: list[dict[str, Any]] = []
    types_raw: list[dict[str, Any]] = []
    statuses_raw: list[dict[str, Any]] = []
    users_raw: list[dict[str, Any]] = []

    async def _fetch_json(path: str, target: list[dict[str, Any]]) -> None:
        try:
            r = await c.get(path)
            if r.status_code == 200 and isinstance(r.json(), list):
                target.extend(r.json())
        except Exception:  # noqa: BLE001
            pass

    async with anyio.create_task_group() as tg:
        tg.start_soon(_fetch_json, f"/teams/{tid}/resources_categories", cats_raw)
        tg.start_soon(_fetch_json, "/items_types", types_raw)
        tg.start_soon(_fetch_json, f"/teams/{tid}/items_status", statuses_raw)
        tg.start_soon(_fetch_json, "/users", users_raw)

    if cats_raw:
        by_title = {str(x.get("title") or "").strip().lower(): int(x["id"]) for x in cats_raw if x.get("id")}
        for role, aliases in _CAT_ALIASES.items():
            if os.environ.get(f"INVENTORY_CAT_{role.upper()}", "").strip().isdigit():
                continue
            for alias in aliases:
                if alias in by_title:
                    _SCHEMA["categories"][role] = by_title[alias]
                    break

    if types_raw:
        tpl_by_cat: dict[int, int] = {}
        for t in types_raw:
            if t.get("id") and t.get("category"):
                tpl_by_cat[int(t["category"])] = int(t["id"])
        for role in ("batch", "chemical", "equipment", "vessel", "storage_location"):
            if os.environ.get(f"INVENTORY_TPL_{role.upper()}", "").strip().isdigit():
                continue
            cid = _SCHEMA["categories"].get(role)
            if cid is not None and int(cid) in tpl_by_cat:
                _SCHEMA["templates"][role] = tpl_by_cat[int(cid)]

    if statuses_raw:
        for s in statuses_raw:
            sid = s.get("id")
            stitle = str(s.get("title") or "").strip().lower()
            if not sid:
                continue
            if "unverified" in stitle or "needs check" in stitle:
                _SCHEMA["statuses"]["unverified"] = int(sid)
            elif "verified" in stitle or "in place" in stitle:
                _SCHEMA["statuses"]["verified"] = int(sid)
            elif "discrepancy" in stitle or "missing" in stitle:
                _SCHEMA["statuses"]["discrepancy"] = int(sid)
            elif "archived" in stitle or "depleted" in stitle:
                _SCHEMA["statuses"]["archived"] = int(sid)

    if users_raw:
        imap: dict[str, str] = {}
        for u in users_raw:
            em = str(u.get("email") or "").strip().lower()
            ini = _initials_from_user_record(u)
            if em and ini:
                imap[em] = ini
        _SCHEMA["user_initials"] = imap

    _SCHEMA["discovered"] = True


def _parse_storage_location_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert eLabFTW `storage_location` resources into the internal STORAGE_UNITS structure."""
    units: list[dict[str, Any]] = []
    for it in items:
        ef = (it.get("metadata_decoded") or {}).get("extra_fields") or {}
        raw_su = str(ef.get("storage_unit_id", {}).get("value") or "").strip()
        su_id = int(raw_su) if raw_su.isdigit() else int(it["id"])
        raw_tag = str(ef.get("apriltag_id", {}).get("value") or "").strip()
        tag_id = int(raw_tag) if raw_tag.isdigit() else None
        full_path = str(ef.get("full_path", {}).get("value") or "").strip()
        raw_title = str(it.get("title") or "").strip()
        clean_name = re.sub(r"^LOC-\d+\s*[—\-:]\s*", "", raw_title).strip() or raw_title
        if not full_path:
            full_path = clean_name
        leaf_name = full_path.split(">")[-1].strip() if ">" in full_path else clean_name

        def _list_field(key: str) -> list[str]:
            val = ef.get(key, {}).get("value")
            if isinstance(val, list):
                return [str(v).strip() for v in val if str(v).strip()]
            if isinstance(val, str) and val.strip():
                return [p.strip() for p in val.split(",") if p.strip()]
            return []

        def _bool_field(key: str) -> bool:
            val = ef.get(key, {}).get("value")
            if isinstance(val, bool):
                return val
            return str(val or "").strip().lower() in ("on", "true", "1", "yes")

        units.append(
            {
                "id": su_id,
                "elab_item_id": int(it["id"]),
                "name": leaf_name,
                "full_path": full_path,
                "level_depth": full_path.count(">"),
                "capacity": None,
                "temperature": str(ef.get("temperature", {}).get("value") or "RT").strip() or "RT",
                "atex_spark_safe": _bool_field("atex_spark_safe"),
                "locked": _bool_field("locked"),
                "secondary_containment": _bool_field("secondary_containment"),
                "allowed_classes": _list_field("allowed_classes"),
                "forbidden_classes": _list_field("forbidden_classes"),
                "apriltag_id": tag_id,
            }
        )
    return units


# --- LiteLLM / OpenAI-Compatible Vision Client (Optional) ------------------------------------

LITELLM_URL = os.environ.get("INVENTORY_LITELLM_URL", "").strip().rstrip("/")
LITELLM_API_KEY = os.environ.get("INVENTORY_LITELLM_API_KEY", "").strip()
LITELLM_MODEL = os.environ.get("INVENTORY_LITELLM_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
LITELLM_REASONING_EFFORT = os.environ.get("INVENTORY_LITELLM_REASONING_EFFORT", "").strip()
LITELLM_MAX_TOKENS = int(os.environ.get("INVENTORY_LITELLM_MAX_TOKENS", "4096"))
LITELLM_ID_TOKEN = os.environ.get("INVENTORY_LITELLM_ID_TOKEN", "").strip()
_llm_transport: httpx.AsyncBaseTransport | None = None  # tests swap in a MockTransport
_ID_TOKEN_CACHE: dict[str, Any] = {"ts": 0.0, "token": ""}
ID_TOKEN_TTL = 2700.0  # 45 minutes

# --- Optional Archive for Label Extraction Photos & Audit Logs ---------------------------------
# Either or both: a local directory (INVENTORY_ARCHIVE_DIR) and a GCS bucket (INVENTORY_ARCHIVE_BUCKET,
# authenticated through the GCP metadata server, so only on Cloud Run, GCE or GKE).

ARCHIVE_DIR = os.environ.get("INVENTORY_ARCHIVE_DIR", "").strip()
ARCHIVE_BUCKET = os.environ.get("INVENTORY_ARCHIVE_BUCKET", "").strip()
ARCHIVE_PREFIX = os.environ.get("INVENTORY_ARCHIVE_PREFIX", "receive-extract").strip("/")
_gcs_transport: httpx.AsyncBaseTransport | None = None  # tests swap in a MockTransport
_GCS_TOKEN_CACHE: dict[str, Any] = {"ts": 0.0, "token": ""}
GCS_TOKEN_TTL = 2700.0  # 45 minutes


# --- Printer Gateway Client (Optional Zebra Label Printer) ------------------------------------

PRINTER_URL = os.environ.get("INVENTORY_PRINTER_URL", "").strip().rstrip("/")
PRINTER_CF_CLIENT_ID = os.environ.get("INVENTORY_PRINTER_CF_CLIENT_ID", "").strip()
PRINTER_CF_CLIENT_SECRET = os.environ.get("INVENTORY_PRINTER_CF_CLIENT_SECRET", "").strip()
_printer_transport: httpx.AsyncBaseTransport | None = None  # tests swap in a MockTransport


class ElabError(Exception):
    pass


class LlmError(Exception):
    pass


class PrinterError(Exception):
    pass


def printer_configured() -> bool:
    if _printer_transport is not None:
        return True
    if not PRINTER_URL:
        return False
    return (
        bool(PRINTER_CF_CLIENT_ID and PRINTER_CF_CLIENT_SECRET)
        or PRINTER_URL.startswith(("http://127.0.0.1", "http://localhost"))
        or os.environ.get("INVENTORY_PRINTER_NO_AUTH", "").strip() == "1"
    )


def _printer_client() -> httpx.AsyncClient:
    headers: dict[str, str] = {}
    if PRINTER_CF_CLIENT_ID:
        headers["CF-Access-Client-Id"] = PRINTER_CF_CLIENT_ID
    if PRINTER_CF_CLIENT_SECRET:
        headers["CF-Access-Client-Secret"] = PRINTER_CF_CLIENT_SECRET
    return httpx.AsyncClient(
        headers=headers,
        timeout=20.0,
        follow_redirects=False,
        transport=_printer_transport,
    )


async def _printer_post(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
    async with _printer_client() as pc:
        resp = await pc.post(f"{PRINTER_URL}{endpoint}", json=payload)
    if resp.status_code in (301, 302, 303, 307, 308):
        raise PrinterError("Printer rejected auth — check Cloudflare Access Service Token.")
    content_type = resp.headers.get("content-type", "").lower()
    if "text/html" in content_type:
        raise PrinterError("Printer rejected auth — check Cloudflare Access Service Token.")
    try:
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        if resp.status_code in (401, 403):
            raise PrinterError("Printer rejected auth — check Cloudflare Access Service Token.") from exc
        raise PrinterError(f"Printer returned non-JSON response ({resp.status_code}).") from exc
    if resp.is_error:
        detail = data.get("detail") if isinstance(data, dict) else resp.text[:200]
        raise PrinterError(f"Printer {endpoint} returned {resp.status_code}: {detail}")
    if not isinstance(data, dict):
        raise PrinterError(f"Printer {endpoint} returned unexpected JSON payload.")
    return data


def initials_for_email(email: str) -> str:
    norm = (email or "").strip().lower()
    raw_override = os.environ.get("INVENTORY_USER_INITIALS", "").strip()
    if raw_override:
        try:
            custom = json.loads(raw_override)
            if isinstance(custom, dict):
                for k, v in custom.items():
                    if str(k).strip().lower() == norm and str(v).strip():
                        return str(v).strip().upper()
        except json.JSONDecodeError:
            pass
    discovered = _SCHEMA.get("user_initials") or {}
    if norm in discovered:
        return str(discovered[norm])
    parts = [p for p in display_name(norm).split() if p]
    if parts:
        return "".join(p[0].upper() for p in parts)
    return "LAB"


def build_item_labels(rec: dict[str, Any], who: str, include_apriltag: bool = True) -> list[dict[str, Any]]:
    """Return the ordered list of label specs for an inventory record."""
    return _build_item_labels_impl(
        rec,
        who=who,
        include_apriltag=include_apriltag,
        elab_web_url=ELAB_WEB_URL,
        vessel_cat_id=_cat("vessel"),
    )


async def _preview_and_autofit_label(design: dict[str, Any]) -> tuple[dict[str, Any], str, list[str]]:
    """Preview a label against the printer service, shrinking/truncating overflowing text up to 8 attempts."""
    fitted = copy.deepcopy(design)
    w_mm = float(fitted["width_mm"])
    h_mm = float(fitted["height_mm"])
    code_els = [el for el in fitted.get("elements", []) if el.get("id") in ("qr", "apriltag")]
    # Leave 0.6 mm (~5 dots at 203 dpi) clear gap before the QR / AprilTag quiet zone
    x_text_limit = (min(float(el["x"]) for el in code_els) - 0.6) if code_els else (w_mm - 0.4)
    min_pt = 3.6

    res: dict[str, Any] = {}
    for _attempt in range(8):
        res = await _printer_post("/api/preview", {"design": fitted})
        if "image" not in res:
            raise PrinterError(f"Preview failed: {res}")
        boxes_by_id = {b["id"]: b for b in res.get("boxes", []) if "id" in b}
        text_els = [el for el in fitted.get("elements", []) if el.get("type") == "text"]
        text_els.sort(key=lambda e: float(e.get("y", 0.0)))
        adjusted = False

        for idx, el in enumerate(text_els):
            b = boxes_by_id.get(el["id"])
            if not b:
                continue
            rx = float(b["x"]) + float(b["w"])
            ry = float(b["y"]) + float(b["h"])
            # Vertical ceiling is either the next text line's y (minus 0.15 mm) or bottom margin
            next_y = float(text_els[idx + 1]["y"]) - 0.15 if idx + 1 < len(text_els) else (h_mm - 0.3)
            y_limit = min(h_mm - 0.3, next_y)

            if rx > x_text_limit or ry > y_limit:
                ratio_x = (x_text_limit - float(b["x"])) / max(0.1, float(b["w"])) if rx > x_text_limit else 1.0
                ratio_y = (y_limit - float(b["y"])) / max(0.1, float(b["h"])) if ry > y_limit else 1.0
                ratio = min(ratio_x, ratio_y)
                cur_pt = float(el.get("font_size_pt", 5.0))

                if cur_pt > min_pt and ratio >= 0.65:
                    new_pt = round(max(min_pt, cur_pt * ratio * 0.92), 2)
                    if new_pt < cur_pt:
                        el["font_size_pt"] = new_pt
                        adjusted = True
                        continue

                if ry > y_limit and cur_pt > min_pt:
                    new_pt = round(max(min_pt, cur_pt * ratio_y * 0.92), 2)
                    if new_pt < cur_pt:
                        el["font_size_pt"] = new_pt
                        adjusted = True

                if rx > x_text_limit:
                    txt = str(el.get("text", ""))
                    if cur_pt > min_pt:
                        el["font_size_pt"] = round(max(min_pt, cur_pt * max(0.75, ratio_x * 0.92)), 2)
                    if len(txt) > 5:
                        keep = min(len(txt) - 1, max(5, int(len(txt) * ratio_x * 0.90)))
                        shortened = truncate_clean(txt, keep)
                        if len(shortened) >= len(txt):
                            shortened = txt[: max(4, keep - 1)].rstrip() + "…"
                        el["text"] = shortened
                    adjusted = True
        if not adjusted:
            break

    overflows: list[str] = []
    for b in res.get("boxes", []):
        rx = round(float(b["x"]) + float(b["w"]), 2)
        ry = round(float(b["y"]) + float(b["h"]), 2)
        if rx > w_mm or ry > h_mm or float(b["x"]) < 0 or float(b["y"]) < 0:
            overflows.append(f"{b['id']} ({rx}x{ry} mm > {w_mm}x{h_mm} mm)")
        elif b.get("type") == "text" and rx > round(x_text_limit + 0.1, 2):
            overflows.append(f"{b['id']} overlaps right code area (x+w={rx} mm > {x_text_limit:.1f} mm)")

    raw_img = str(res["image"]).strip()
    image_data_url = raw_img if raw_img.startswith("data:image/") else f"data:image/png;base64,{raw_img}"
    return fitted, image_data_url, overflows


def _elab_client() -> httpx.AsyncClient:
    if not ELAB_API_KEY:
        raise ElabError("This server has no eLabFTW API key configured.")
    base_url = ELAB_URL or ("https://elab.example.org/api/v2" if _transport is not None else "")
    if not base_url:
        raise ElabError("This server has no eLabFTW URL configured (set INVENTORY_ELAB_URL).")
    return httpx.AsyncClient(
        base_url=base_url,
        headers={"Authorization": ELAB_API_KEY},
        timeout=20.0,
        limits=httpx.Limits(max_connections=25, max_keepalive_connections=25),
        transport=_transport,
    )


async def _get_litellm_id_token() -> str:
    """OIDC ID token for an LLM proxy that sits behind Cloud Run IAM, otherwise "".

    Only fetched when this app runs on Cloud Run and the proxy is itself a `*.run.app` service,
    because any other endpoint (OpenAI, a self-hosted LiteLLM, Ollama) expects the API key
    in `Authorization` instead.
    """
    if LITELLM_ID_TOKEN:
        return LITELLM_ID_TOKEN
    if not os.environ.get("K_SERVICE") or _llm_transport is not None:
        return ""
    host = (urllib.parse.urlsplit(LITELLM_URL).hostname or "").lower()
    if not host.endswith(".run.app"):
        return ""
    now = time.time()
    if _ID_TOKEN_CACHE["token"] and (now - _ID_TOKEN_CACHE["ts"] < ID_TOKEN_TTL):
        return _ID_TOKEN_CACHE["token"]
    meta_url = (
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
        f"?audience={LITELLM_URL}"
    )
    async with httpx.AsyncClient(timeout=5.0) as mc:
        resp = await mc.get(meta_url, headers={"Metadata-Flavor": "Google"})
        if resp.status_code != 200:
            raise LlmError(f"Metadata server returned {resp.status_code} fetching OIDC ID token")
        tok = resp.text.strip()
        _ID_TOKEN_CACHE["ts"] = now
        _ID_TOKEN_CACHE["token"] = tok
        return tok


async def _get_gcs_access_token() -> str:
    if _gcs_transport is not None:
        return "test-gcs-token"
    now = time.time()
    if _GCS_TOKEN_CACHE["token"] and (now - _GCS_TOKEN_CACHE["ts"] < GCS_TOKEN_TTL):
        return _GCS_TOKEN_CACHE["token"]
    meta_url = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
    async with httpx.AsyncClient(timeout=5.0) as mc:
        resp = await mc.get(meta_url, headers={"Metadata-Flavor": "Google"})
        if resp.status_code != 200:
            raise RuntimeError(f"Metadata server returned {resp.status_code} fetching GCS access token")
        tok = str(resp.json().get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("Metadata server returned empty GCS access token")
        _GCS_TOKEN_CACHE["ts"] = now
        _GCS_TOKEN_CACHE["token"] = tok
        return tok


MAX_RECEIVE_MEDIA_ITEMS = 10
MAX_RECEIVE_IMAGE_DATA_URL_BYTES = 8 * 1024 * 1024
MAX_RECEIVE_VIDEO_DATA_URL_BYTES = 20 * 1024 * 1024
MAX_RECEIVE_TOTAL_MEDIA_BYTES = 24 * 1024 * 1024

_MEDIA_MIME_EXTS: dict[str, str] = {
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif",
    "video/mp4": "mp4",
    "video/webm": "webm",
    "video/quicktime": "mov",
    "video/x-m4v": "m4v",
    "video/3gpp": "3gp",
    "video/mpeg": "mpg",
    "video/mpg": "mpg",
    "video/x-msvideo": "avi",
    "video/avi": "avi",
}


def _collect_media_data_urls(payload: dict[str, Any]) -> list[str]:
    """Accept either `media_data_urls` (list) or legacy `image_data_url` (single string)."""
    raw_list = payload.get("media_data_urls")
    if raw_list is not None:
        if not isinstance(raw_list, list):
            raise ValueError("media_data_urls must be a list of data:image/... or data:video/... URLs.")
        return [str(item or "").strip() for item in raw_list if str(item or "").strip()]
    single = str(payload.get("image_data_url") or "").strip()
    return [single] if single else []


def _parse_media_data_url(data_url: str) -> tuple[str, str, str, bytes]:
    """Parse a data:image/... or data:video/... base64 URL into (kind, mime_type, ext, raw_bytes)."""
    if not data_url or not data_url.startswith(("data:image/", "data:video/")) or "," not in data_url:
        raise ValueError("Each media item must be a non-empty data:image/... or data:video/... base64 URL.")
    header, b64_data = data_url.split(",", 1)
    mime_type = header.split(";")[0].split(":", 1)[1].strip().lower()
    if not mime_type.startswith(("image/", "video/")):
        raise ValueError(f"Unsupported media MIME type: {mime_type!r}.")
    kind = "video" if mime_type.startswith("video/") else "image"
    ext = _MEDIA_MIME_EXTS.get(mime_type) or ("mp4" if kind == "video" else "jpg")
    try:
        raw_bytes = base64.b64decode(b64_data)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"Invalid base64 media data: {exc}") from exc
    return kind, mime_type, ext, raw_bytes


def _build_media_upload_payloads(
    media_data_urls: list[str], *, prefix: str = "arrival_", strict: bool = False
) -> list[tuple[str, bytes, str]]:
    """Decode media data URLs into (filename, bytes, mime_type) tuples with clean sequential names."""
    parsed: list[tuple[str, str, str, bytes]] = []
    for url in media_data_urls:
        try:
            parsed.append(_parse_media_data_url(url))
        except Exception as e:  # noqa: BLE001
            if strict:
                raise
            logger.warning("Failed decoding arrival media item: %s", e)

    image_total = sum(1 for kind, *_ in parsed if kind == "image")
    video_total = sum(1 for kind, *_ in parsed if kind == "video")
    image_idx = 0
    video_idx = 0
    payloads: list[tuple[str, bytes, str]] = []
    for kind, mime_type, ext, raw_bytes in parsed:
        if kind == "video":
            video_idx += 1
            stem = f"{prefix}video" if video_total == 1 else f"{prefix}video_{video_idx}"
        else:
            image_idx += 1
            stem = f"{prefix}photo" if image_total == 1 else f"{prefix}photo_{image_idx}"
        payloads.append((f"{stem}.{ext}", raw_bytes, mime_type))
    return payloads


async def _archive_extraction(
    media_data_urls: str | list[str],
    *,
    actor_email: str,
    status: str,
    finish_reason: str | None = None,
    usage: dict[str, Any] | None = None,
    raw_text: str = "",
    extracted: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Best-effort archive of extraction media (photos/videos) and result JSON, for debugging and audit.

    Writes to INVENTORY_ARCHIVE_DIR and/or INVENTORY_ARCHIVE_BUCKET; a failure is logged and never
    fails the extraction.
    """
    if not ARCHIVE_DIR and not ARCHIVE_BUCKET:
        return
    try:
        now = time.gmtime()
        day = time.strftime("%Y-%m-%d", now)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", now)
        run_id = f"{stamp}_{uuid.uuid4().hex[:8]}"
        base_path = f"{ARCHIVE_PREFIX}/{day}/{run_id}" if ARCHIVE_PREFIX else f"{day}/{run_id}"

        urls = [media_data_urls] if isinstance(media_data_urls, str) else list(media_data_urls)
        media_payloads = _build_media_upload_payloads(urls, prefix="", strict=False)

        record = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", now),
            "actor_email": actor_email,
            "model_alias": LITELLM_MODEL,
            "reasoning_effort": LITELLM_REASONING_EFFORT,
            "max_tokens": LITELLM_MAX_TOKENS,
            "media_count": len(media_payloads),
            "media_types": [mime for _, _, mime in media_payloads],
            "status": status,
            "finish_reason": finish_reason,
            "usage": usage or {},
            "raw_text": raw_text,
            "extracted": extracted,
            "error": error,
        }
        record_bytes = json.dumps(record, indent=2).encode("utf-8")
        objects: list[tuple[str, bytes, str]] = [
            (f"{base_path}/{fname}", raw_bytes, mime_type) for fname, raw_bytes, mime_type in media_payloads
        ]
        objects.append((f"{base_path}/result.json", record_bytes, "application/json"))
    except Exception as e:  # noqa: BLE001
        logger.warning("Extraction archive failed: %s: %s", type(e).__name__, e)
        return

    if ARCHIVE_DIR:
        try:
            for obj_name, body, _ctype in objects:
                dest = Path(ARCHIVE_DIR) / obj_name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(body)
        except Exception as e:  # noqa: BLE001
            logger.warning("Local extraction archive failed: %s: %s", type(e).__name__, e)

    if not ARCHIVE_BUCKET:
        return
    try:
        token = await _get_gcs_access_token()
        auth_headers = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient(timeout=30.0, transport=_gcs_transport) as gc:
            for obj_name, body, ctype in objects:
                url = (
                    f"https://storage.googleapis.com/upload/storage/v1/b/{ARCHIVE_BUCKET}/o"
                    f"?uploadType=media&name={urllib.parse.quote(obj_name, safe='')}"
                )
                resp = await gc.post(url, headers={**auth_headers, "Content-Type": ctype}, content=body)
                if resp.is_error:
                    logger.warning("GCS archive upload %s failed with %s: %s", obj_name, resp.status_code, resp.text[:200])
    except Exception as e:  # noqa: BLE001
        logger.warning("GCS extraction archive failed: %s: %s", type(e).__name__, e)


def _resolve_storage_unit_from_string(loc_str: str, default_sid: int) -> dict[str, Any]:
    loc_str = (loc_str or "").strip()
    if loc_str in STORAGE_BY_PATH:
        return STORAGE_BY_PATH[loc_str]
    for u in STORAGE_UNITS:
        if u.get("capacity") != 0 and loc_str and (
            loc_str.lower() in str(u.get("full_path", "")).lower()
            or loc_str.lower() in str(u.get("name", "")).lower()
        ):
            return u
    if default_sid in STORAGE_BY_ID:
        return STORAGE_BY_ID[default_sid]
    fallback_leaf = next((u for u in STORAGE_UNITS if u.get("capacity") != 0), None)
    return fallback_leaf or {"id": 0, "name": "Unassigned", "full_path": "Unassigned", "temperature": "RT"}


def _extract_code(title: str, ef: dict[str, Any], item_id: int, default_prefix: str = "BCH") -> str:
    m = re.search(r"\b(BCH-\d+|CHE-\d+|VES-\d+|CARBOY-\d+|(?:[A-Z0-9]+-)?EQ-\d+[A-Z]?|ALQ-\d+)\b", title)
    if m:
        return m.group(1)
    for k in ("Batch ID", "che_id", "vessel_id", "asset_id", "Aliquot ID"):
        v = str(ef.get(k, {}).get("value") or "").strip()
        if v:
            return v
    return f"{default_prefix}-{item_id:03d}"


def _clean_substance_name(title: str) -> str:
    s = re.sub(r"^(?:BCH-\d+|CHE-\d+|VES-\d+|(?:[A-Z0-9]+-)?EQ-\d+[A-Z]?)\s*[—\-:]\s*", "", title).strip()
    s = re.sub(r"\s*\[VES-\d+\]\s*$", "", s).strip()
    return s or title


async def _fetch_live_inventory() -> dict[str, Any]:
    """Discover eLabFTW schema and fetch Solutions, Vendor Items, Batches/Chemicals, Equipment,
    Vessels, and Storage Locations from eLabFTW using ?extended=1."""
    async with _elab_client() as c:
        await _discover_elab_schema(c)
        fetch_roles = ("solutions", "batch", "chemical", "vendor_item", "equipment", "vessel", "storage_location")
        cat_ids = sorted({int(cid) for r in fetch_roles if (cid := _cat(r)) is not None})
        cat_lists: dict[int, list[dict[str, Any]]] = {}

        async def _get_cat(cat_id: int) -> None:
            r = await c.get(f"/items?cat={cat_id}&limit=500&extended=1")
            if r.status_code == 200 and isinstance(r.json(), list):
                cat_lists[cat_id] = r.json()
            else:
                cat_lists[cat_id] = []

        async with anyio.create_task_group() as tg:
            for cat_id in cat_ids:
                tg.start_soon(_get_cat, cat_id)

        full_items: dict[int, dict[str, Any]] = {}
        fallback_ids: set[int] = set()
        for cat_id in cat_ids:
            for row in cat_lists.get(cat_id, []):
                iid = int(row["id"])
                if isinstance(row.get("metadata_decoded"), dict):
                    full_items[iid] = row
                elif "metadata" in row:
                    raw_meta = row.get("metadata")
                    decoded: dict[str, Any] = {}
                    if isinstance(raw_meta, str) and raw_meta.strip():
                        try:
                            parsed = json.loads(raw_meta)
                            if isinstance(parsed, dict):
                                decoded = parsed
                        except json.JSONDecodeError:
                            decoded = {}
                    elif isinstance(raw_meta, dict):
                        decoded = raw_meta
                    row["metadata_decoded"] = decoded
                    full_items[iid] = row
                else:
                    fallback_ids.add(iid)

        if fallback_ids:
            sem = anyio.Semaphore(10)

            async def _get_one(iid: int) -> None:
                async with sem:
                    resp = await c.get(f"/items/{iid}")
                    if resp.status_code == 200:
                        full_items[iid] = resp.json()

            async with anyio.create_task_group() as tg:
                for iid in sorted(fallback_ids):
                    tg.start_soon(_get_one, iid)

        # GET /items?extended=1 returns metadata_decoded/metadata but omits items_links.
        # Fetch /items/{id}/items_links for batches/chemicals that don't carry an explicit
        # vendor_item or Parent resource extra_field so their governing vendor item or solution resolves.
        batch_or_chem_cats = {cid for cid in (_cat("batch"), _cat("chemical")) if cid is not None}
        need_links_ids: list[int] = []
        for iid, item in full_items.items():
            if int(item.get("category") or 0) not in batch_or_chem_cats:
                continue
            if "items_links" in item:
                continue
            ef = (item.get("metadata_decoded") or {}).get("extra_fields") or {}
            vi_val = str(ef.get("vendor_item", {}).get("value") or "").strip()
            ps_val = str(ef.get("Parent resource", {}).get("value") or "").strip()
            if not vi_val.isdigit() and not ps_val.isdigit():
                need_links_ids.append(iid)

        if need_links_ids:
            link_sem = anyio.Semaphore(20)

            async def _get_links(iid: int) -> None:
                async with link_sem:
                    lr = await c.get(f"/items/{iid}/items_links")
                    if lr.status_code == 200 and isinstance(lr.json(), list):
                        full_items[iid]["items_links"] = lr.json()

            async with anyio.create_task_group() as tg:
                for iid in sorted(need_links_ids):
                    tg.start_soon(_get_links, iid)

        loc_cat = _cat("storage_location")
        if loc_cat is not None:
            loc_items = [it for it in full_items.values() if int(it.get("category") or 0) == loc_cat]
            if loc_items:
                parsed_units = _parse_storage_location_items(loc_items)
                if parsed_units:
                    _set_storage_units(parsed_units)

    return _build_inventory_from_raw_items(full_items, live_source=True)


def _build_inventory_from_raw_items(full_items: dict[int, dict[str, Any]], live_source: bool = True) -> dict[str, Any]:
    tags_map: dict[str, dict[str, Any]] = {}
    bottles_by_item_id: dict[int, dict[str, Any]] = {}
    active_batches_by_vessel: dict[int, dict[str, Any]] = {}

    cat_batch = _cat("batch")
    cat_chemical = _cat("chemical")
    cat_solutions = _cat("solutions")
    cat_vendor_item = _cat("vendor_item")
    cat_equipment = _cat("equipment")
    cat_vessel = _cat("vessel")
    batch_or_chem_cats = {c for c in (cat_batch, cat_chemical) if c is not None}
    archived_status = _status("archived")

    # 1. Populate all shelf / tub / bench Location Tags
    location_entries: list[dict[str, Any]] = []
    for tid, u in sorted(STORAGE_BY_TAG.items()):
        loc_name = str(u["name"])
        loc_elab_id = u.get("elab_item_id")
        loc_entry = {
            "tag_id": tid,
            "pool": "location",
            "storage_id": int(u["id"]),
            "code": f"LOC-{int(u['id']):02d}",
            "title": loc_name,
            "full_path": str(u["full_path"]),
            "short_path": short_location_name(str(u["full_path"])),
            "temperature": str(u.get("temperature") or "RT"),
            "allowed_classes": list(u.get("allowed_classes") or []),
            "forbidden_classes": list(u.get("forbidden_classes") or []),
            "locked": bool(u.get("locked")),
            "secondary_containment": bool(u.get("secondary_containment")),
            "atex_spark_safe": bool(u.get("atex_spark_safe")),
            "elab_url": _elab_item_url(int(loc_elab_id)) if loc_elab_id else _elab_search_url(loc_name),
        }
        tags_map[str(tid)] = loc_entry
        location_entries.append(loc_entry)

    # 2. First pass over Batches & Chemical containers
    for iid, item in sorted(full_items.items()):
        cat_id = int(item.get("category") or 0)
        if cat_id not in batch_or_chem_cats:
            continue
        ef = (item.get("metadata_decoded") or {}).get("extra_fields", {})
        title = str(item.get("title") or "")
        container_state = str(ef.get("container_state", {}).get("value") or "In cabinet / location").strip()
        is_retired = container_state.lower() in ("empty / disposed",) or int(item.get("status") or _status("verified")) == archived_status

        # Governing definition: Parent resource (Solution cat 2) or vendor_item (Vendor Item cat 11)
        parent_sol_val = str(ef.get("Parent resource", {}).get("value") or "").strip()
        vi_val = str(ef.get("vendor_item", {}).get("value") or "").strip()
        gov_item = item
        gov_kind = "batch"
        if vi_val.isdigit() and int(vi_val) in full_items:
            gov_item = full_items[int(vi_val)]
            gov_kind = "chemical"
        elif parent_sol_val.isdigit() and int(parent_sol_val) in full_items:
            gov_item = full_items[int(parent_sol_val)]
            gov_kind = "solution_batch"
        else:
            for lnk in item.get("items_links") or []:
                lid_raw = lnk.get("entityid") or lnk.get("itemid")
                if lid_raw is not None and str(lid_raw).isdigit():
                    lid = int(lid_raw)
                    target_item = full_items.get(lid)
                    if not target_item:
                        continue
                    tcat = int(target_item.get("category") or 0)
                    if tcat == (cat_vendor_item or 11):
                        gov_item = target_item
                        gov_kind = "chemical"
                        break
                    if tcat == (cat_solutions or 2):
                        gov_item = target_item
                        gov_kind = "solution_batch"
                        break

        gef = (gov_item.get("metadata_decoded") or {}).get("extra_fields", {})
        profile = classify_governing_profile(title, cat_id, str(gov_item.get("title") or title), gef)

        loc_str = str(ef.get("storage_location", {}).get("value") or profile["default_storage_path"]).strip()
        cur_unit = _resolve_storage_unit_from_string(loc_str, profile["default_storage_id"])
        cur_sid = int(cur_unit["id"])
        cur_fp = str(cur_unit["full_path"])

        qty_val = str(ef.get("current_quantity", {}).get("value") or ef.get("initial_net_qty", {}).get("value") or "").strip()
        qty_unit = str(ef.get("current_quantity", {}).get("unit") or ef.get("initial_net_qty", {}).get("unit") or "").strip()
        qty_display = f"{qty_val} {qty_unit}".strip() if qty_val else ""

        raw_tag = str(ef.get("apriltag_id", {}).get("value") or "").strip()
        tag_id = int(raw_tag) if raw_tag.isdigit() else None

        vessel_val = str(ef.get("vessel", {}).get("value") or "").strip()
        vessel_id = int(vessel_val) if vessel_val.isdigit() else None

        code = _extract_code(title, ef, iid, "CHE" if gov_kind == "chemical" else "BCH")
        substance_name = _clean_substance_name(title)

        ok_home, home_errors = validate_storage_assignment(profile, cur_unit, title)

        gov_id = int(gov_item.get("id") or iid)
        record = {
            "tag_id": tag_id,
            "pool": "chemical" if gov_kind == "chemical" else "batch",
            "item_id": iid,
            "category": cat_id,
            "code": code,
            "title": title,
            "substance_name": substance_name,
            "quantity": qty_display,
            "lot_number": str(ef.get("lot_number", {}).get("value") or "").strip(),
            "arrived_or_prepared": str(
                ef.get("Date prepared", {}).get("value")
                or ef.get("arrived", {}).get("value")
                or str(item.get("created_at") or "")[:10]
            ).strip(),
            "expiry": str(ef.get("expiry", {}).get("value") or "").strip(),
            "opened_date": str(ef.get("opened_date", {}).get("value") or "").strip(),
            "container_state": container_state,
            "status_id": int(item.get("status") or 1),
            "retired": is_retired,
            "vessel_item_id": vessel_id,
            "vessel_elab_url": _elab_item_url(vessel_id) if vessel_id else None,
            "governing_id": gov_id,
            "governing_elab_url": _elab_item_url(gov_id) if gov_id != iid else None,
            "current_storage_id": cur_sid,
            "current_storage_path": cur_fp,
            "current_storage_short": short_location_name(cur_fp),
            "current_storage_tag_id": cur_unit.get("apriltag_id"),
            "home_valid": ok_home,
            "home_errors": home_errors,
            "elab_url": _elab_item_url(iid),
            "profile": profile,
        }
        bottles_by_item_id[iid] = record
        if tag_id is not None:
            prev_tag = tags_map.get(str(tag_id))
            if not (prev_tag and not prev_tag.get("retired") and is_retired):
                tags_map[str(tag_id)] = record
        if vessel_id is not None and not is_retired:
            active_batches_by_vessel[vessel_id] = record

    # 3. Second pass over Reusable Vessels
    default_vessel_sid = _find_default_storage_id("general_nonhaz", ("glassware", "labware", "ambient"))
    default_vessel_unit = STORAGE_BY_ID.get(default_vessel_sid) or {}
    general_nonhaz_sids = [
        int(u["id"]) for u in STORAGE_UNITS
        if u.get("capacity") != 0 and ("general_nonhaz" in (u.get("allowed_classes") or []) or "transient_fume_hood" in (u.get("allowed_classes") or []))
    ]
    for iid, item in sorted(full_items.items()):
        cat_id = int(item.get("category") or 0)
        if cat_vessel is None or cat_id != cat_vessel:
            continue
        ef = (item.get("metadata_decoded") or {}).get("extra_fields", {})
        title = str(item.get("title") or "")
        raw_tag = str(ef.get("apriltag_id", {}).get("value") or "").strip()
        tag_id = int(raw_tag) if raw_tag.isdigit() else None
        vessel_code = _extract_code(title, ef, iid, "VES")
        vessel_state = str(ef.get("vessel_state", {}).get("value") or "Clean / available").strip()
        tare_g = str(ef.get("tare_weight_g", {}).get("value") or "").strip()
        cap_val = str(ef.get("nominal_capacity", {}).get("value") or "").strip()
        cap_unit = str(ef.get("nominal_capacity", {}).get("unit") or "mL").strip()

        linked_batch = active_batches_by_vessel.get(iid)
        if linked_batch:
            # Merge vessel hardware tag with the active batch contents inside it
            merged = dict(linked_batch)
            merged["tag_id"] = tag_id
            merged["pool"] = "vessel"
            merged["vessel_item_id"] = iid
            merged["vessel_code"] = vessel_code
            merged["vessel_state"] = vessel_state
            merged["tare_weight_g"] = tare_g
            merged["vessel_elab_url"] = _elab_item_url(iid)
            merged["code"] = f"{linked_batch['code']} ({vessel_code})"
            if tag_id is not None:
                tags_map[str(tag_id)] = merged
                linked_batch["tag_id"] = tag_id
                linked_batch["vessel_elab_url"] = merged["vessel_elab_url"]
        else:
            loc_str = str(ef.get("storage_location", {}).get("value") or "").strip()
            cur_unit = _resolve_storage_unit_from_string(loc_str, default_vessel_sid)
            profile = {
                "governing_title": title,
                "req_temp": "RT",
                "req_class": "general_nonhaz",
                "class_label": "General Shelving (Clean Glassware / Labware)",
                "ghs_signal": "None",
                "h_statements": [],
                "ghs_words": [],
                "special_checks": [],
                "glove_type": "Nitrile (>=0.11 mm, EN 374)",
                "eye_protection": "Safety glasses (EN 166)",
                "default_storage_id": default_vessel_sid,
                "default_storage_path": str(default_vessel_unit.get("full_path") or ""),
                "default_storage_short": short_location_name(str(default_vessel_unit.get("full_path") or "")),
                "default_storage_tag_id": default_vessel_unit.get("apriltag_id"),
                "allowed_storage_ids": general_nonhaz_sids,
            }
            v_record = {
                "tag_id": tag_id,
                "pool": "vessel",
                "item_id": iid,
                "category": cat_vessel,
                "code": vessel_code,
                "vessel_code": vessel_code,
                "title": title,
                "substance_name": f"Empty Vessel ({vessel_state})",
                "quantity": f"{cap_val} {cap_unit}".strip(),
                "tare_weight_g": tare_g,
                "container_state": vessel_state,
                "status_id": int(item.get("status") or _status("verified")),
                "retired": vessel_state.lower() in ("damaged / retired",),
                "current_storage_id": int(cur_unit["id"]),
                "current_storage_path": str(cur_unit["full_path"]),
                "current_storage_short": short_location_name(str(cur_unit["full_path"])),
                "current_storage_tag_id": cur_unit.get("apriltag_id"),
                "home_valid": True,
                "home_errors": [],
                "elab_url": _elab_item_url(iid),
                "profile": profile,
            }
            bottles_by_item_id[iid] = v_record
            if tag_id is not None:
                tags_map[str(tag_id)] = v_record

    # 4. Third pass over Equipment
    for iid, item in sorted(full_items.items()):
        cat_id = int(item.get("category") or 0)
        if cat_equipment is None or cat_id != cat_equipment:
            continue
        ef = (item.get("metadata_decoded") or {}).get("extra_fields", {})
        title = str(item.get("title") or "")
        raw_tag = str(ef.get("apriltag_id", {}).get("value") or "").strip()
        tag_id = int(raw_tag) if raw_tag.isdigit() else None
        asset_code = _extract_code(title, ef, iid, EQUIPMENT_PREFIX)
        op_state = str(ef.get("operational_state", {}).get("value") or "Operational").strip()
        room_loc = str(ef.get("location", {}).get("value") or "").strip()

        # Map equipment to an associated storage_id when it acts as a bench/fridge context anchor
        assoc_sid = None
        tl = title.lower()
        for keyword, hints in (
            ("bioreactor", ("bioreactor",)),
            ("tff", ("tff",)),
            ("fridge", ("+4", "fridge")),
            ("+4", ("+4", "fridge")),
            ("-20", ("-20", "freezer")),
            ("-80", ("-80", "ult")),
            ("ult", ("-80", "ult")),
            ("fume", ("fume",)),
        ):
            if keyword in tl:
                matched = next(
                    (
                        int(u["id"])
                        for u in STORAGE_UNITS
                        if u.get("capacity") != 0
                        and any(h in str(u.get("full_path") or "").lower() for h in hints)
                    ),
                    None,
                )
                if matched is not None:
                    assoc_sid = matched
                    break

        eq_record = {
            "tag_id": tag_id,
            "pool": "equipment",
            "item_id": iid,
            "category": cat_equipment,
            "code": asset_code,
            "title": title,
            "substance_name": _clean_substance_name(title),
            "operational_state": op_state,
            "location": room_loc,
            "associated_storage_id": assoc_sid,
            "pat_due_date": str(ef.get("pat_due_date", {}).get("value") or "").strip(),
            "next_inspection_due": str(ef.get("next_inspection_due", {}).get("value") or "").strip(),
            "expiry_date": str(ef.get("expiry_date", {}).get("value") or "").strip(),
            "elab_url": _elab_item_url(iid),
        }
        if tag_id is not None:
            tags_map[str(tag_id)] = eq_record

    # 5. Solutions, Vessels summary, and Vendor Items
    solutions: list[dict[str, Any]] = []
    for iid, item in sorted(full_items.items()):
        if cat_solutions is None or int(item.get("category") or 0) != cat_solutions:
            continue
        ef = (item.get("metadata_decoded") or {}).get("extra_fields", {})
        title = str(item.get("title") or "").strip()
        profile = classify_governing_profile(title, cat_solutions, title, ef)
        sterilisation = str(ef.get("Sterilisation method", {}).get("value") or "").strip()
        raw_shelf = str(ef.get("shelf_life_days", {}).get("value") or "").strip()
        shelf_life_days = int(float(raw_shelf)) if re.match(r"^\d+(\.\d+)?$", raw_shelf) else None
        shelf_life_source = str(ef.get("shelf_life_source", {}).get("value") or "").strip()
        compound_ids = [
            int(c["id"])
            for c in (item.get("compounds_links") or [])
            if str(c.get("id") or "").isdigit()
        ]
        solutions.append(
            {
                "id": int(iid),
                "title": title,
                "storage_temp": profile["req_temp"],
                "sterilisation_method": sterilisation,
                "shelf_life_days": shelf_life_days,
                "shelf_life_source": shelf_life_source,
                "ghs_signal": profile["ghs_signal"],
                "h_statements": profile["h_statements"],
                "ghs_words": profile["ghs_words"],
                "class_label": profile["class_label"],
                "default_storage_id": profile["default_storage_id"],
                "default_storage_short": profile["default_storage_short"],
                "allowed_storage_ids": profile["allowed_storage_ids"],
                "compound_ids": compound_ids,
                "elab_url": _elab_item_url(iid),
                "profile": profile,
            }
        )
    solutions.sort(key=lambda s: s["title"].lower())

    vessels_list: list[dict[str, Any]] = []
    max_ves = 0
    for iid, item in sorted(full_items.items()):
        if cat_vessel is None or int(item.get("category") or 0) != cat_vessel:
            continue
        ef = (item.get("metadata_decoded") or {}).get("extra_fields", {})
        title = str(item.get("title") or "").strip()
        raw_tag = str(ef.get("apriltag_id", {}).get("value") or "").strip()
        tag_id = int(raw_tag) if raw_tag.isdigit() else None
        vessel_code = _extract_code(title, ef, iid, "VES")
        for text in (vessel_code, title):
            m = re.search(r"\bVES-(\d+)\b", text)
            if m:
                max_ves = max(max_ves, int(m.group(1)))
        vessel_state = str(ef.get("vessel_state", {}).get("value") or "Clean / available").strip()
        vessel_type = str(ef.get("vessel_type", {}).get("value") or "").strip()
        tare_g = str(ef.get("tare_weight_g", {}).get("value") or "").strip()
        cap_val = str(ef.get("nominal_capacity", {}).get("value") or "").strip()
        cap_unit = str(ef.get("nominal_capacity", {}).get("unit") or "mL").strip()
        loc_str = str(ef.get("storage_location", {}).get("value") or "").strip()
        cur_unit = _resolve_storage_unit_from_string(loc_str, default_vessel_sid)
        linked_batch = active_batches_by_vessel.get(iid)
        vessels_list.append(
            {
                "item_id": int(iid),
                "code": vessel_code,
                "title": title,
                "tag_id": tag_id,
                "vessel_type": vessel_type,
                "nominal_capacity": f"{cap_val} {cap_unit}".strip() if cap_val else "",
                "nominal_capacity_ml": float(cap_val) if re.match(r"^\d+(\.\d+)?$", cap_val) else None,
                "tare_weight_g": tare_g,
                "vessel_state": vessel_state,
                "storage_short": short_location_name(str(cur_unit["full_path"])),
                "active_batch_id": linked_batch["item_id"] if linked_batch else None,
                "active_batch_code": linked_batch["code"] if linked_batch else None,
                "active_batch_title": linked_batch["title"] if linked_batch else None,
                "active_batch_expiry": linked_batch.get("expiry") if linked_batch else None,
                "elab_url": _elab_item_url(iid),
            }
        )
    vessels_list.sort(key=lambda v: (int(v["tag_id"]) if v["tag_id"] is not None else 9999, v["item_id"]))

    vendor_items: list[dict[str, Any]] = []
    for iid, item in sorted(full_items.items()):
        if cat_vendor_item is None or int(item.get("category") or 0) != cat_vendor_item:
            continue
        ef = (item.get("metadata_decoded") or {}).get("extra_fields", {})
        title = str(item.get("title") or "").strip()
        catalog_number = str(
            ef.get("catalog_number", {}).get("value")
            or ef.get("Catalog number", {}).get("value")
            or ef.get("catalogue_number", {}).get("value")
            or ef.get("sku", {}).get("value")
            or ""
        ).strip()
        sds_drive_url = str(ef.get("sds_drive_url", {}).get("value") or "").strip()
        sds_version_date = str(ef.get("sds_version_date", {}).get("value") or "").strip()
        compound_ids = [
            int(c["id"])
            for c in (item.get("compounds_links") or [])
            if str(c.get("id") or "").isdigit()
        ]
        profile = classify_governing_profile(title, cat_vendor_item, title, ef)
        vendor_items.append(
            {
                "id": int(iid),
                "title": title,
                "catalog_number": catalog_number,
                "storage_temp": profile["req_temp"],
                "ghs_signal": profile["ghs_signal"],
                "h_statements": profile["h_statements"],
                "ghs_words": profile["ghs_words"],
                "class_label": profile["class_label"],
                "default_storage_id": profile["default_storage_id"],
                "default_storage_short": profile["default_storage_short"],
                "sds_drive_url": sds_drive_url,
                "sds_version_date": sds_version_date,
                "compound_ids": compound_ids,
                "elab_url": _elab_item_url(iid),
                "profile": profile,
            }
        )
    vendor_items.sort(key=lambda v: v["title"].lower())

    # Only populate fallback fixtures when running offline tests without a live eLabFTW connection
    if not live_source:
        _inject_demo_showcase_tags_if_free(tags_map, bottles_by_item_id)

    active_tags = {int(k) for k, v in tags_map.items() if not v.get("retired")}
    next_apriltag_id = next(
        (tid for tid in range(POOL_CHEMICAL[0], POOL_CHEMICAL[1] + 1) if tid not in active_tags),
        None,
    )
    next_vessel_tag_id = next(
        (tid for tid in range(POOL_VESSEL[0], POOL_VESSEL[1] + 1) if tid not in active_tags),
        None,
    )

    max_bch = 0
    for rec in bottles_by_item_id.values():
        if rec.get("category") == 4 or str(rec.get("code") or "").startswith("BCH-"):
            for text in (str(rec.get("code") or ""), str(rec.get("title") or "")):
                m = re.search(r"\bBCH-(\d+)\b", text)
                if m:
                    max_bch = max(max_bch, int(m.group(1)))
    next_batch_number = max_bch + 1
    next_vessel_number = max_ves + 1

    searchable_items = sorted(
        [v for v in tags_map.values() if v.get("pool") in ("chemical", "batch", "vessel", "equipment")],
        key=lambda x: int(x.get("tag_id") or 9999),
    )

    return {
        "live_source": live_source,
        "fetched_at": int(time.time()),
        "tags": tags_map,
        "locations": location_entries,
        "items": searchable_items,
        "by_item_id": {str(k): v for k, v in bottles_by_item_id.items()},
        "vendor_items": vendor_items,
        "solutions": solutions,
        "vessels": vessels_list,
        "next_apriltag_id": next_apriltag_id,
        "next_vessel_tag_id": next_vessel_tag_id,
        "next_batch_number": next_batch_number,
        "next_vessel_number": next_vessel_number,
    }


def _inject_demo_showcase_tags_if_free(
    tags_map: dict[str, dict[str, Any]],
    bottles_by_item_id: dict[int, dict[str, Any]],
) -> None:
    """Populate realistic lab inventory items on unused tag IDs when not already allocated in eLabFTW,
    and ensure #300 and #301 exist even if running offline without an API key."""
    defaults = [
        {
            "tag_id": 300,
            "item_id": 17,
            "category": 4,
            "code": "BCH-001",
            "title": "BCH-001 — Ammonium chloride (500 g)",
            "gov_title": "Ammonium chloride",
            "quantity": "500 g",
            "lot_number": "BCCK4514",
            "arrived": "2025-04-22",
            "storage_id": 21,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "Warning"},
                "h_statements": {"value": ["H302", "H319"]},
                "health_hazard_h": {"value": "2"},
                "chemical_type": {"value": "Salt (nitrogen source)"},
                "glove_type": {"value": "Nitrile (>=0.11 mm, EN 374)"},
                "eye_protection": {"value": "Safety glasses (EN 166)"},
            },
        },
        {
            "tag_id": 301,
            "item_id": 1077,
            "category": 4,
            "code": "BCH-002",
            "title": "BCH-002 — InstantBlue Coomassie Protein Stain (ISB1L) (1000 mL)",
            "gov_title": "InstantBlue Coomassie Protein Stain (ISB1L)",
            "quantity": "1000 mL",
            "lot_number": "ab119211",
            "arrived": "2026-11-17",
            "storage_id": 28,
            "gef": {
                "Storage condition": {"value": "4"},
                "ghs_signal": {"value": "Warning"},
                "h_statements": {"value": ["H315", "H319"]},
                "health_hazard_h": {"value": "2"},
                "chemical_type": {"value": "Dye / Stain"},
                "glove_type": {"value": "Nitrile (>=0.11 mm, EN 374)"},
                "eye_protection": {"value": "Safety glasses (EN 166)"},
            },
        },
        {
            "tag_id": 302,
            "item_id": 1059,
            "category": 4,
            "code": "CHE-003",
            "title": "CHE-003 — D-Glucose, anhydrous (1000 g)",
            "gov_title": "D-Glucose, anhydrous",
            "quantity": "1000 g",
            "lot_number": "G0500-26",
            "arrived": "2026-11-10",
            "storage_id": 21,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "None"},
                "h_statements": {"value": ["Not classified"]},
                "health_hazard_h": {"value": "1"},
                "chemical_type": {"value": "Carbohydrate (sugar)"},
                "glove_type": {"value": "Nitrile (>=0.11 mm, EN 374)"},
                "eye_protection": {"value": "Safety glasses (EN 166)"},
            },
        },
        {
            "tag_id": 303,
            "item_id": 1052,
            "category": 4,
            "code": "CHE-004",
            "title": "CHE-004 — Methanol, >=99.9% (2.5 L)",
            "gov_title": "Methanol",
            "quantity": "2.5 L",
            "lot_number": "34860-M",
            "arrived": "2026-11-12",
            "storage_id": 12,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "Danger"},
                "h_statements": {"value": ["H225", "H301", "H311", "H331", "H370"]},
                "health_hazard_h": {"value": "3"},
                "chemical_type": {"value": "Solvent (alcohol)"},
                "glove_type": {"value": "Butyl (>=0.5 mm) / Viton"},
                "eye_protection": {"value": "Safety glasses (EN 166)"},
            },
        },
        {
            "tag_id": 304,
            "item_id": 1051,
            "category": 4,
            "code": "CHE-005",
            "title": "CHE-005 — Sulfuric acid, conc. 95–98% (500 mL)",
            "gov_title": "Sulfuric acid, conc.",
            "quantity": "500 mL",
            "lot_number": "339741-S",
            "arrived": "2026-11-12",
            "storage_id": 18,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "Danger"},
                "h_statements": {"value": ["H290", "H314", "H318"]},
                "health_hazard_h": {"value": "2"},
                "chemical_type": {"value": "Acid"},
                "organic_inorganic": {"value": "Inorganic"},
                "glove_type": {"value": "Viton (>=0.7 mm) / Butyl"},
                "eye_protection": {"value": "Goggles + face shield"},
            },
        },
        {
            "tag_id": 305,
            "item_id": 1053,
            "category": 4,
            "code": "CHE-006",
            "title": "CHE-006 — Ammonium hydroxide, 28–35% (2.5 L)",
            "gov_title": "Ammonium hydroxide, 28–35%",
            "quantity": "2.5 L",
            "lot_number": "460800-A",
            "arrived": "2026-11-12",
            "storage_id": 19,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "Danger"},
                "h_statements": {"value": ["H314", "H318", "H335", "H400", "H410"]},
                "health_hazard_h": {"value": "2"},
                "chemical_type": {"value": "Base"},
                "glove_type": {"value": "Butyl (>=0.5 mm) / Viton"},
                "eye_protection": {"value": "Goggles + face shield"},
            },
        },
        {
            "tag_id": 100,
            "item_id": 1029,
            "category": 16,
            "pool": "vessel",
            "code": "BCH-003 (VES-001)",
            "vessel_code": "VES-001",
            "title": "BCH-003 — 0.5 M NaOH (TFF CIP Solution) (1000 mL) [VES-001]",
            "gov_title": "0.5 M NaOH (TFF CIP Solution)",
            "quantity": "1000 mL",
            "lot_number": "CIP-2026-11",
            "arrived": "2026-11-17",
            "storage_id": 19,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "Danger"},
                "h_statements": {"value": ["H290", "H314"]},
                "health_hazard_h": {"value": "2"},
                "chemical_type": {"value": "Base"},
                "glove_type": {"value": "Nitrile (>=0.11 mm, EN 374)"},
                "eye_protection": {"value": "Tightly fitting goggles (EN 166)"},
            },
        },
        {
            "tag_id": 101,
            "item_id": 186,
            "category": 16,
            "pool": "vessel",
            "code": "BCH-004 (VES-002)",
            "vessel_code": "VES-002",
            "title": "BCH-004 — YPD Media (1000 mL) [VES-002]",
            "gov_title": "YPD",
            "quantity": "1000 mL",
            "lot_number": "YPD-2026-11",
            "arrived": "2026-11-17",
            "storage_id": 23,
            "gef": {
                "Storage condition": {"value": "RT"},
                "ghs_signal": {"value": "None"},
                "h_statements": {"value": ["Not classified"]},
                "health_hazard_h": {"value": "1"},
                "chemical_type": {"value": "Prepared Media / Buffer"},
                "glove_type": {"value": "Nitrile (>=0.11 mm, EN 374)"},
                "eye_protection": {"value": "Safety glasses (EN 166)"},
            },
        },
    ]

    for d in defaults:
        tid_str = str(d["tag_id"])
        if tid_str in tags_map:
            continue
        profile = classify_governing_profile(d["title"], d["category"], d["gov_title"], d["gef"])
        unit = STORAGE_BY_ID[d["storage_id"]]
        rec = {
            "tag_id": d["tag_id"],
            "pool": d.get("pool", "chemical"),
            "item_id": d["item_id"],
            "category": d["category"],
            "code": d["code"],
            "vessel_code": d.get("vessel_code", ""),
            "title": d["title"],
            "substance_name": _clean_substance_name(d["title"]),
            "quantity": d["quantity"],
            "lot_number": d["lot_number"],
            "arrived_or_prepared": d["arrived"],
            "expiry": "",
            "container_state": "In cabinet / location",
            "status_id": 1,
            "retired": False,
            "current_storage_id": d["storage_id"],
            "current_storage_path": str(unit["full_path"]),
            "current_storage_short": short_location_name(str(unit["full_path"])),
            "current_storage_tag_id": unit.get("apriltag_id"),
            "home_valid": True,
            "home_errors": [],
            "elab_url": _elab_item_url(d["item_id"]),
            "profile": profile,
        }
        tags_map[tid_str] = rec
        bottles_by_item_id.setdefault(int(d["item_id"]), rec)


async def _background_refresh() -> None:
    global _REFRESH_IN_FLIGHT
    try:
        snap = await _fetch_live_inventory()
        _SNAPSHOT_CACHE["ts"] = time.time()
        _SNAPSHOT_CACHE["data"] = snap
    except Exception as e:  # noqa: BLE001
        logger.warning("Background eLabFTW refresh failed: %s", e)
    finally:
        _REFRESH_IN_FLIGHT = False


async def get_inventory_snapshot(force_refresh: bool = False) -> dict[str, Any]:
    global _REFRESH_IN_FLIGHT
    now = time.time()
    if not force_refresh and _SNAPSHOT_CACHE["data"] is not None:
        if ELAB_API_KEY and (now - _SNAPSHOT_CACHE["ts"] >= CACHE_TTL) and not _REFRESH_IN_FLIGHT:
            _REFRESH_IN_FLIGHT = True
            asyncio.create_task(_background_refresh())
        return _SNAPSHOT_CACHE["data"]
    if ELAB_API_KEY:
        try:
            snap = await _fetch_live_inventory()
            _SNAPSHOT_CACHE["ts"] = now
            _SNAPSHOT_CACHE["data"] = snap
            return snap
        except Exception as e:  # noqa: BLE001
            logger.warning("eLabFTW fetch failed, falling back to cached/offline snapshot: %s", e)
            if _SNAPSHOT_CACHE["data"] is not None:
                return _SNAPSHOT_CACHE["data"]
    snap = _build_inventory_from_raw_items({}, live_source=False)
    _SNAPSHOT_CACHE["ts"] = now
    _SNAPSHOT_CACHE["data"] = snap
    return snap


# --- Spatial Scene Evaluator (Shelf Tags + Peer Consensus + COSHH Co-location) ----------------


def evaluate_scene(
    snapshot: dict[str, Any],
    detections: list[dict[str, Any]],
    pinned_storage_id: int | None = None,
    target_query: str = "",
) -> dict[str, Any]:
    """Evaluate a camera frame's detected AprilTags to determine:
    1. What each tag is and where it belongs
    2. Where the camera is looking (via explicit shelf tags #50..#83, equipment tags #1..#49,
       pinned shelf context, or peer-bottle neighbour consensus)
    3. Which bottles are in the wrong place or violate COSHH/temperature rules
    4. Whether any two visible bottles have a direct chemical-to-chemical COSHH conflict
    5. Which tag matches the user's search/highlight target.
    """
    tags_map = snapshot["tags"]
    q_norm = (target_query or "").strip().lower()

    location_anchors: list[dict[str, Any]] = []
    bottle_dets: list[dict[str, Any]] = []
    equipment_dets: list[dict[str, Any]] = []
    unknown_dets: list[dict[str, Any]] = []

    seen_tids: set[int] = set()
    for raw_d in detections:
        try:
            tid = int(raw_d["tag_id"])
        except (KeyError, TypeError, ValueError):
            continue
        if tid in seen_tids:
            continue
        seen_tids.add(tid)
        cx = float(raw_d.get("cx", 0.5))
        cy = float(raw_d.get("cy", 0.5))
        info = tags_map.get(str(tid))
        if not info:
            unknown_dets.append({"tag_id": tid, "cx": cx, "cy": cy, "pool": "unassigned"})
            continue

        pool = info.get("pool")
        if pool == "location":
            location_anchors.append({"tag_id": tid, "cx": cx, "cy": cy, "unit": STORAGE_BY_ID[int(info["storage_id"])], "info": info})
        elif pool == "equipment":
            equipment_dets.append({"tag_id": tid, "cx": cx, "cy": cy, "info": info})
            assoc_sid = info.get("associated_storage_id")
            if assoc_sid and int(assoc_sid) in STORAGE_BY_ID:
                location_anchors.append(
                    {
                        "tag_id": tid,
                        "cx": cx,
                        "cy": cy,
                        "unit": STORAGE_BY_ID[int(assoc_sid)],
                        "info": info,
                        "via_equipment": True,
                    }
                )
        else:
            bottle_dets.append({"tag_id": tid, "cx": cx, "cy": cy, "info": info})

    # Step 1: Determine scene-level and per-bottle observed storage unit
    scene_context: dict[str, Any] = {
        "method": "none",
        "storage_id": None,
        "full_path": None,
        "short_path": "No shelf context yet",
        "temperature": None,
        "anchor_tag_id": None,
        "explanation": "Point at a shelf AprilTag (#050..#083) or scan 2+ neighbour bottles to infer location.",
    }

    bottle_assigned_unit: dict[int, tuple[dict[str, Any] | None, str, int | None]] = {}

    if len(location_anchors) == 1:
        anc = location_anchors[0]
        u = anc["unit"]
        method = "equipment_tag" if anc.get("via_equipment") else "shelf_tag"
        scene_context = {
            "method": method,
            "storage_id": int(u["id"]),
            "full_path": str(u["full_path"]),
            "short_path": short_location_name(str(u["full_path"])),
            "temperature": str(u.get("temperature") or "RT"),
            "anchor_tag_id": anc["tag_id"],
            "explanation": f"Detected location tag #{anc['tag_id']:03d} ({short_location_name(str(u['full_path']))}).",
        }
        for b in bottle_dets:
            bottle_assigned_unit[b["tag_id"]] = (u, method, anc["tag_id"])

    elif len(location_anchors) >= 2:
        # Multiple shelf/tub tags visible simultaneously: match each bottle to nearest location tag in 2D image space
        names = [short_location_name(str(a["unit"]["full_path"])) for a in location_anchors]
        scene_context = {
            "method": "multi_shelf_proximity",
            "storage_id": int(location_anchors[0]["unit"]["id"]),
            "full_path": str(location_anchors[0]["unit"]["full_path"]),
            "short_path": f"{len(location_anchors)} shelves/tubs in view",
            "temperature": str(location_anchors[0]["unit"].get("temperature") or "RT"),
            "anchor_tag_id": location_anchors[0]["tag_id"],
            "explanation": f"Matching each bottle to nearest visible shelf/tub tag ({', '.join(names[:3])}).",
        }
        for b in bottle_dets:
            best_anc = min(
                location_anchors,
                key=lambda a: (b["cx"] - a["cx"]) ** 2 + (1.35 * (b["cy"] - a["cy"])) ** 2,
            )
            bottle_assigned_unit[b["tag_id"]] = (best_anc["unit"], "nearest_shelf_tag", best_anc["tag_id"])

    elif pinned_storage_id is not None and int(pinned_storage_id) in STORAGE_BY_ID:
        u = STORAGE_BY_ID[int(pinned_storage_id)]
        scene_context = {
            "method": "pinned_shelf",
            "storage_id": int(u["id"]),
            "full_path": str(u["full_path"]),
            "short_path": short_location_name(str(u["full_path"])),
            "temperature": str(u.get("temperature") or "RT"),
            "anchor_tag_id": u.get("apriltag_id"),
            "explanation": f"Pinned to {short_location_name(str(u['full_path']))}.",
        }
        for b in bottle_dets:
            bottle_assigned_unit[b["tag_id"]] = (u, "pinned_shelf", u.get("apriltag_id"))

    elif len(bottle_dets) >= 2:
        # Neighbour / peer bottle consensus when no shelf tag is in frame
        counts: dict[int, list[int]] = {}
        for b in bottle_dets:
            sid = int(b["info"]["current_storage_id"])
            counts.setdefault(sid, []).append(b["tag_id"])
        ranked = sorted(counts.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        top_sid, top_tids = ranked[0]
        second_len = len(ranked[1][1]) if len(ranked) > 1 else 0

        if len(top_tids) >= 2 and len(top_tids) > second_len:
            u = STORAGE_BY_ID[top_sid]
            scene_context = {
                "method": "peer_consensus",
                "storage_id": top_sid,
                "full_path": str(u["full_path"]),
                "short_path": short_location_name(str(u["full_path"])),
                "temperature": str(u.get("temperature") or "RT"),
                "anchor_tag_id": u.get("apriltag_id"),
                "explanation": f"Inferred location from {len(top_tids)} of {len(bottle_dets)} neighbouring bottles registered at {short_location_name(str(u['full_path']))}.",
            }
            for b in bottle_dets:
                bottle_assigned_unit[b["tag_id"]] = (u, "peer_consensus", u.get("apriltag_id"))
        elif len(ranked) >= 2:
            # Split neighbours (e.g. 1 bottle from Shelf A + 1 bottle from +4 °C Fridge)
            scene_context = {
                "method": "peer_conflict",
                "storage_id": None,
                "full_path": None,
                "short_path": "Conflicting bottle homes",
                "temperature": None,
                "anchor_tag_id": None,
                "explanation": "Visible bottles belong to different storage locations; scan the shelf tag to confirm which one is out of place.",
            }
            for b in bottle_dets:
                bottle_assigned_unit[b["tag_id"]] = (None, "peer_conflict", None)
    else:
        for b in bottle_dets:
            bottle_assigned_unit[b["tag_id"]] = (None, "none", None)

    # Step 2: Evaluate each bottle against its observed storage unit
    evaluated_bottles: list[dict[str, Any]] = []
    misplaced_bottles: list[dict[str, Any]] = []

    for b in bottle_dets:
        tid = b["tag_id"]
        info = b["info"]
        profile = info["profile"]
        obs_unit, obs_method, anchor_tid = bottle_assigned_unit.get(tid, (None, "none", None))

        is_target = False
        if q_norm:
            haystack = f"#{tid} {tid:03d} {info.get('code', '')} {info.get('title', '')} {info.get('substance_name', '')}".lower()
            is_target = q_norm in haystack

        if obs_unit is not None:
            obs_sid = int(obs_unit["id"])
            obs_fp = str(obs_unit["full_path"])
            obs_short = short_location_name(obs_fp)
            ok_safety, safety_errors = validate_storage_assignment(profile, obs_unit, info["title"])
            matches_registered = obs_sid == int(info["current_storage_id"])

            if matches_registered and ok_safety:
                status = "in_place"
                is_misplaced = False
                headline = "✓ IN PLACE"
                reasons = [f"Confirmed at registered home ({obs_short})."]
            elif not ok_safety:
                status = "wrong_place"
                is_misplaced = True
                headline = (
                    f"⚠ WRONG TEMP ({profile['req_temp']} °C REQ.)"
                    if any("Temperature mismatch" in e for e in safety_errors)
                    else "🚨 WRONG PLACE · COSHH"
                )
                reasons = list(safety_errors)
                reasons.append(f"Should be at: {info['current_storage_short']} (Tag #{info.get('current_storage_tag_id') or '—'}).")
            else:
                # Safe according to COSHH/temp rules, but registered on a different shelf in eLabFTW
                if obs_sid in (35, 36, 56):
                    status = "allowed_elsewhere"
                    is_misplaced = False
                    headline = "⇄ ACTIVE BENCH / RIG"
                    reasons = [
                        f"Registered home is {info['current_storage_short']}, currently on active process tray {obs_short}."
                    ]
                else:
                    status = "wrong_place"
                    is_misplaced = True
                    headline = "⚠ WRONG SHELF"
                    reasons = [
                        f"Seen at {obs_short}, but registered in eLabFTW at {info['current_storage_short']} (Tag #{info.get('current_storage_tag_id') or '—'})."
                    ]
        elif obs_method == "peer_conflict":
            obs_sid = None
            obs_fp = None
            obs_short = "Conflicting neighbours"
            ok_safety = False
            status = "peer_conflict"
            is_misplaced = True
            headline = "⚠ NEIGHBOUR CONFLICT"
            reasons = [
                f"Sitting next to bottle(s) registered at a different location. This bottle belongs at {info['current_storage_short']}."
            ]
        else:
            obs_sid = None
            obs_fp = None
            obs_short = None
            ok_safety = info.get("home_valid", True)
            status = "unanchored"
            is_misplaced = False
            headline = f"HOME: {info['current_storage_short']}"
            reasons = [f"Registered location: {info['current_storage_path']}."]

        eb = {
            "tag_id": tid,
            "cx": b["cx"],
            "cy": b["cy"],
            "item_id": info["item_id"],
            "code": info["code"],
            "title": info["title"],
            "substance_name": info["substance_name"],
            "quantity": info["quantity"],
            "container_state": info["container_state"],
            "ghs_signal": profile["ghs_signal"],
            "h_statements": profile["h_statements"],
            "ghs_words": profile["ghs_words"],
            "req_temp": profile["req_temp"],
            "req_class": profile["req_class"],
            "class_label": profile["class_label"],
            "glove_type": profile["glove_type"],
            "eye_protection": profile["eye_protection"],
            "expected_storage_id": info["current_storage_id"],
            "expected_storage_path": info["current_storage_path"],
            "expected_storage_short": info["current_storage_short"],
            "expected_tag_id": info.get("current_storage_tag_id"),
            "observed_storage_id": obs_sid,
            "observed_storage_path": obs_fp,
            "observed_storage_short": obs_short,
            "observed_method": obs_method,
            "anchor_tag_id": anchor_tid,
            "status": status,
            "is_misplaced": is_misplaced,
            "coshh_violation": status == "wrong_place" and not ok_safety,
            "headline": headline,
            "reasons": reasons,
            "is_target": is_target,
            "elab_url": info["elab_url"],
            "vessel_elab_url": info.get("vessel_elab_url"),
            "governing_elab_url": info.get("governing_elab_url"),
        }
        evaluated_bottles.append(eb)
        if is_misplaced:
            misplaced_bottles.append(eb)

    # Step 3: Pairwise chemical-to-chemical COSHH & temperature co-location checks
    co_location_alerts: list[dict[str, Any]] = []
    for i in range(len(evaluated_bottles)):
        for j in range(i + 1, len(evaluated_bottles)):
            a = evaluated_bottles[i]
            b = evaluated_bottles[j]
            # If two bottles are explicitly matched to two DIFFERENT COSHH tubs, they are segregated
            if (
                a["anchor_tag_id"] is not None
                and b["anchor_tag_id"] is not None
                and a["anchor_tag_id"] != b["anchor_tag_id"]
            ):
                continue

            ca, cb = a["req_class"], b["req_class"]
            pair_classes = {ca, cb}

            if (ca in ("corrosive_acid_inorganic", "corrosive_acid_organic") and cb == "corrosive_base") or (
                cb in ("corrosive_acid_inorganic", "corrosive_acid_organic") and ca == "corrosive_base"
            ):
                co_location_alerts.append(
                    {
                        "severity": "critical",
                        "tag_ids": [a["tag_id"], b["tag_id"]],
                        "title": "CRITICAL COSHH: Acid + Base/Alkali Side-by-Side",
                        "detail": f"{a['code']} ({a['substance_name']}) and {b['code']} ({b['substance_name']}) are incompatible (violent exothermic neutralisation risk). Segregate into Tub 5 (Acids) and Tub 6 (Bases).",
                    }
                )
            elif "oxidiser" in pair_classes and bool(
                pair_classes & {"flammable_liquid", "corrosive_acid_inorganic", "corrosive_acid_organic", "corrosive_base", "cmr_toxic_acid_sensitive"}
            ):
                co_location_alerts.append(
                    {
                        "severity": "critical",
                        "tag_ids": [a["tag_id"], b["tag_id"]],
                        "title": "CRITICAL COSHH: Oxidiser Next to Incompatible Reagent",
                        "detail": f"{a['code']} ({a['substance_name']}) and {b['code']} ({b['substance_name']}) must never be stored together.",
                    }
                )
            elif pair_classes == {"corrosive_acid_inorganic", "corrosive_acid_organic"}:
                co_location_alerts.append(
                    {
                        "severity": "warning",
                        "tag_ids": [a["tag_id"], b["tag_id"]],
                        "title": "COSHH Segregation: Mineral Acid + Organic Acid",
                        "detail": f"{a['code']} and {b['code']} must be separated into Tub 5 (Inorganic Acids) and Tub 4 (Organic Acids).",
                    }
                )
            elif a["req_temp"] != b["req_temp"]:
                co_location_alerts.append(
                    {
                        "severity": "warning",
                        "tag_ids": [a["tag_id"], b["tag_id"]],
                        "title": f"Temperature Conflict ({a['req_temp']} °C vs {b['req_temp']} °C)",
                        "detail": f"{a['code']} ({a['substance_name']}) requires {a['req_temp']} °C while {b['code']} ({b['substance_name']}) requires {b['req_temp']} °C — one of these bottles is in the wrong place.",
                    }
                )

    # If a co-location alert flagged two bottles that were previously "unanchored", mark them misplaced
    flagged_tids = {tid for alert in co_location_alerts for tid in alert["tag_ids"]}
    for eb in evaluated_bottles:
        if eb["tag_id"] in flagged_tids and eb["status"] == "unanchored":
            eb["status"] = "peer_conflict"
            eb["is_misplaced"] = True
            eb["headline"] = "⚠ INCOMPATIBLE NEIGHBOUR"
            if eb not in misplaced_bottles:
                misplaced_bottles.append(eb)

    # Step 4: Target search resolution across the entire inventory (even if not yet in camera view)
    target_matches: list[dict[str, Any]] = []
    if q_norm:
        for item in snapshot["items"]:
            tid = item.get("tag_id")
            hay = f"#{tid} {tid or ''} {item.get('code', '')} {item.get('title', '')} {item.get('substance_name', '')}".lower()
            if q_norm in hay:
                in_view = any(eb["tag_id"] == tid for eb in evaluated_bottles)
                target_matches.append(
                    {
                        "tag_id": tid,
                        "item_id": item.get("item_id"),
                        "code": item.get("code"),
                        "title": item.get("title"),
                        "substance_name": item.get("substance_name"),
                        "expected_storage_short": item.get("current_storage_short") or item.get("location"),
                        "expected_storage_path": item.get("current_storage_path") or item.get("location"),
                        "expected_tag_id": item.get("current_storage_tag_id"),
                        "elab_url": item.get("elab_url"),
                        "in_view": in_view,
                    }
                )

    return {
        "scene_context": scene_context,
        "locations_in_view": [a["info"] | {"cx": a["cx"], "cy": a["cy"]} for a in location_anchors],
        "equipment_in_view": [e["info"] | {"cx": e["cx"], "cy": e["cy"]} for e in equipment_dets],
        "bottles": evaluated_bottles,
        "misplaced_count": len(misplaced_bottles),
        "misplaced_bottles": misplaced_bottles,
        "co_location_alerts": co_location_alerts,
        "unknown_tags": unknown_dets,
        "target_query": target_query,
        "target_matches": target_matches,
    }


# --- One-Tap eLabFTW Write-Back Actions -------------------------------------------------------


async def perform_item_action(
    item_id: int,
    action: str,
    actor_email: str,
    storage_id: int | None = None,
    reason: str = "",
) -> dict[str, Any]:
    """Execute a verified one-tap action (`verify`, `checkout_bench`, `move`, `flag_discrepancy`)
    against eLabFTW, enforcing COSHH/temperature validation on moves."""
    snap = await get_inventory_snapshot()
    rec = snap["by_item_id"].get(str(item_id))
    if not rec:
        raise ValueError(f"Item #{item_id} not found in inventory.")

    profile = rec["profile"]

    if action == "move":
        if storage_id is None or int(storage_id) not in STORAGE_BY_ID:
            raise ValueError(f"Unknown storage_id={storage_id}.")
        target_unit = STORAGE_BY_ID[int(storage_id)]
        ok, errs = validate_storage_assignment(profile, target_unit, rec["title"])
        if not ok:
            raise ValueError("COSHH / Storage safety check blocked move: " + " | ".join(errs))

    if not ELAB_API_KEY:
        # Update in-memory snapshot when running in local dev without an API key
        if action == "verify":
            rec["status_id"] = 1
            rec["container_state"] = "In cabinet / location"
        elif action == "confirm_putaway":
            rec["status_id"] = 1
            rec["container_state"] = "In cabinet / location"
        elif action == "checkout_bench":
            rec["container_state"] = "Out on bench"
        elif action == "move" and storage_id is not None:
            u = STORAGE_BY_ID[int(storage_id)]
            rec["current_storage_id"] = int(u["id"])
            rec["current_storage_path"] = str(u["full_path"])
            rec["current_storage_short"] = short_location_name(str(u["full_path"]))
            rec["current_storage_tag_id"] = u.get("apriltag_id")
            rec["container_state"] = "In cabinet / location"
            rec["status_id"] = 1
        elif action == "mark_low_reorder":
            rec["container_state"] = "Low / reorder"
            return {
                "ok": True,
                "item_id": item_id,
                "action": action,
                "item": rec,
                "procurement_request_id": None,
                "sds_gate": {"status": "ok", "warnings": [], "has_pdf_sds": True},
                "persisted": "memory",
            }
        elif action == "flag_discrepancy":
            rec["status_id"] = 3
        return {"ok": True, "item_id": item_id, "action": action, "item": rec, "persisted": "memory"}

    procurement_request_id: int | None = None
    sds_gate: dict[str, Any] | None = None
    async with _elab_client() as c:
        r = await c.get(f"/items/{item_id}")
        if r.status_code != 200:
            raise ElabError(f"eLabFTW returned {r.status_code} reading item #{item_id}")
        live_item = r.json()
        meta = live_item.get("metadata_decoded") or {"extra_fields": {}}
        ef = meta.setdefault("extra_fields", {})
        patch_payload: dict[str, Any] = {}
        comment_text = ""

        if action == "verify":
            if "container_state" in ef:
                ef["container_state"]["value"] = "In cabinet / location"
            patch_payload = {"metadata": json.dumps(meta), "status": _status("verified")}
            comment_text = f"[nventory] Verified in place at '{rec['current_storage_path']}' by {actor_email}."

        elif action == "confirm_putaway":
            if "container_state" in ef:
                ef["container_state"]["value"] = "In cabinet / location"
            patch_payload = {"metadata": json.dumps(meta), "status": _status("verified")}
            ghs_note = (
                f"{profile.get('ghs_signal')} ({', '.join(profile.get('h_statements') or [])})"
                if profile.get("ghs_signal") not in (None, "", "None") or profile.get("h_statements")
                else "Non-hazardous"
            )
            comment_text = (
                f"[nventory] Put-away confirmed in '{rec['current_storage_path']}' "
                f"(GHS/SDS acknowledged: {ghs_note}) by {actor_email}."
            )

        elif action == "checkout_bench":
            if "container_state" in ef:
                ef["container_state"]["value"] = "Out on bench"
            patch_payload = {"metadata": json.dumps(meta)}
            comment_text = f"[nventory] Checked out to bench by {actor_email}."

        elif action == "move" and storage_id is not None:
            target_unit = STORAGE_BY_ID[int(storage_id)]
            new_fp = str(target_unit["full_path"])
            if "storage_location" in ef:
                opts = list(ef["storage_location"].get("options") or [])
                if new_fp not in opts:
                    opts.append(new_fp)
                    ef["storage_location"]["options"] = opts
                ef["storage_location"]["value"] = new_fp
            if "container_state" in ef:
                ef["container_state"]["value"] = "In cabinet / location"
            patch_payload = {"metadata": json.dumps(meta), "status": _status("verified")}
            comment_text = f"[nventory] Moved to '{new_fp}' (#{storage_id}) by {actor_email}."

        elif action == "mark_low_reorder":
            if "container_state" in ef:
                ef["container_state"]["value"] = "Low / reorder"
            patch_payload = {"metadata": json.dumps(meta)}
            vid_raw = str(ef.get("vendor_item", {}).get("value") or "").strip()
            linked_vid = int(vid_raw) if vid_raw.isdigit() else None
            if linked_vid is None:
                for lk in live_item.get("items_links") or []:
                    if int(lk.get("category_id") or 0) == _cat("vendor_item") and str(lk.get("entityid") or "").isdigit():
                        linked_vid = int(lk["entityid"])
                        break
            if linked_vid is not None:
                v_by_id = {int(v["id"]): v for v in (snap.get("vendor_items") or [])}
                v_item = v_by_id.get(linked_vid)
                sds_gate = _assess_vendor_sds_gate(v_item)
                warn_suffix = (
                    f" [SDS/COSHH CHECK NEEDED: {'; '.join(sds_gate['warnings'])}]"
                    if sds_gate["warnings"]
                    else ""
                )
                req_body = (
                    f"[nventory] Low stock reorder triggered from {rec['code']} "
                    f"({rec['substance_name']}) by {actor_email}.{warn_suffix}"
                )
                pr_resp = await c.post(
                    f"/teams/{_team_id()}/procurement_requests",
                    json={"entity_id": linked_vid, "qty_ordered": 1, "body": req_body, "quote": 0},
                )
                if not pr_resp.is_error:
                    loc = pr_resp.headers.get("Location") or pr_resp.headers.get("location") or ""
                    if loc and loc.rstrip("/").split("/")[-1].isdigit():
                        procurement_request_id = int(loc.rstrip("/").split("/")[-1])
                    else:
                        try:
                            procurement_request_id = int(pr_resp.json().get("id") or 0) or None
                        except Exception:  # noqa: BLE001
                            procurement_request_id = None
                else:
                    logger.warning("Procurement request creation for vendor_item #%s failed: %s", linked_vid, pr_resp.status_code)
            comment_text = (
                f"[nventory] Marked Low / reorder by {actor_email}"
                + (f" (created procurement request #{procurement_request_id})." if procurement_request_id else ".")
            )

        elif action == "flag_discrepancy":
            patch_payload = {"status": _status("discrepancy")}
            comment_text = f"[nventory] Discrepancy flagged by {actor_email}: {reason or 'Misplaced or missing during AR scan'}."
        else:
            raise ValueError(f"Unsupported action {action!r}.")

        pr = await c.patch(f"/items/{item_id}", json=patch_payload)
        if pr.is_error:
            raise ElabError(f"eLabFTW PATCH /items/{item_id} failed with {pr.status_code}")

        if comment_text:
            await c.post(f"/items/{item_id}/comments", json={"comment": comment_text})

    # Refresh cache and return updated item
    new_snap = await get_inventory_snapshot(force_refresh=True)
    out: dict[str, Any] = {
        "ok": True,
        "item_id": item_id,
        "action": action,
        "item": new_snap["by_item_id"].get(str(item_id), rec),
        "persisted": "elabftw",
    }
    if action == "mark_low_reorder":
        out["procurement_request_id"] = procurement_request_id
        out["sds_gate"] = sds_gate
    return out


def _normalize_storage_temp(raw: Any) -> str:
    s = str(raw or "").strip().upper()
    if "-80" in s:
        return "-80"
    if "-20" in s:
        return "-20"
    if s in ("4", "4C", "+4", "+4C", "4 °C", "+4 °C") or s.startswith("4 ") or s.startswith("+4"):
        return "4"
    return "RT"


def _normalize_ghs_signal(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s == "danger":
        return "Danger"
    if s == "warning":
        return "Warning"
    return "None"


_GHS_RANK = {"None": 0, "Warning": 1, "Danger": 2}
_PO_REF_RE = re.compile(
    os.environ.get("INVENTORY_PO_REGEX", r"\b([A-Za-z]{2,10}-PO\d{3,6}|PO[-#]?\d{3,6})\b")
)
_AMAZON_ORDER_RE = re.compile(r"Order\s*#?(\d{3}-\d{7}-\d{7})", re.IGNORECASE)
_CONSUMABLE_KEYWORDS = (
    "glove", "filter", "weighing boat", "spatula", "funnel", "sponge", "foil",
    "bag", "face shield", "jug", "retriever", "pipette tip", "falcon", "tube",
    "plate", "pad", "wipes", "kimwipe", "parafilm", "syringe", "cuvette", "rack",
)


def _parse_po_ref(body: str | None) -> str:
    txt = str(body or "")
    m = _PO_REF_RE.search(txt)
    if m:
        return m.group(1)
    am = _AMAZON_ORDER_RE.search(txt)
    if am:
        return f"Amazon #{am.group(1)}"
    return "Unassigned PO"


def _is_consumable_item(vendor_item: dict[str, Any] | None, title: str) -> bool:
    if vendor_item is not None:
        short_loc = str(vendor_item.get("default_storage_short") or "").lower()
        if "dry consumables" in short_loc or "glassware" in short_loc or "consumables" in short_loc:
            return True
    low = f"{title} {(vendor_item or {}).get('title') or ''}".lower()
    return any(kw in low for kw in _CONSUMABLE_KEYWORDS)


SDS_MAX_AGE_DAYS = 365 * 3


def _assess_vendor_sds_gate(vendor_item: dict[str, Any] | None) -> dict[str, Any]:
    """Check whether a vendor item has an attached/linked SDS PDF and a non-stale sds_version_date."""
    if vendor_item is None:
        return {
            "status": "missing_sds",
            "warnings": ["No linked vendor item in eLabFTW"],
            "has_pdf_sds": False,
            "sds_version_date": "",
            "is_stale": False,
        }
    sds_url = str(vendor_item.get("sds_drive_url") or "").strip()
    sds_date = str(vendor_item.get("sds_version_date") or "").strip()
    low_url = sds_url.lower()
    elab_host = urllib.parse.urlparse(ELAB_WEB_URL).netloc.lower() if ELAB_WEB_URL else ""
    has_pdf_sds = bool(
        sds_url
        and (
            (elab_host and elab_host in low_url)
            or "app/download.php" in low_url
            or "drive.google.com" in low_url
            or ".pdf" in low_url
            or "sds" in low_url
            or "msds" in low_url
        )
    )
    warnings: list[str] = []
    if not sds_url:
        warnings.append("Missing SDS PDF on vendor item")
    elif not has_pdf_sds:
        warnings.append("SDS URL is a product page, not an SDS PDF")

    is_stale = False
    if sds_date:
        try:
            parsed_dt = time.strptime(sds_date[:10], "%Y-%m-%d")
            age_days = int((time.time() - time.mktime(parsed_dt)) / 86400)
            if age_days > SDS_MAX_AGE_DAYS:
                is_stale = True
                warnings.append(f"SDS is >3 years old ({sds_date[:10]}) — check for newer revision")
        except ValueError:
            warnings.append(f"Invalid SDS version date ({sds_date})")
    elif has_pdf_sds:
        warnings.append("Missing SDS version date")

    h_clean = _clean_h_set(vendor_item.get("h_statements"))
    sig = str(vendor_item.get("ghs_signal") or "None")
    if not has_pdf_sds and sig == "None" and not h_clean:
        warnings.append("Hazards are 'Not classified' without a verified SDS PDF")

    if not has_pdf_sds:
        status = "missing_sds"
    elif is_stale:
        status = "stale_sds"
    elif warnings:
        status = "unverified_hazards"
    else:
        status = "ok"
    return {
        "status": status,
        "warnings": warnings,
        "has_pdf_sds": has_pdf_sds,
        "sds_version_date": sds_date,
        "is_stale": is_stale,
    }


def _compute_po_summary(all_requests: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for r in all_requests:
        state = int(r.get("state") or 0)
        if state == 60:
            continue
        po = _parse_po_ref(r.get("body"))
        g = groups.setdefault(
            po,
            {
                "po_ref": po,
                "total_lines": 0,
                "received_lines": 0,
                "remaining_lines": 0,
                "fully_received": False,
                "is_tracked_po": bool(_PO_REF_RE.fullmatch(po)),
                "po_ready_message": "",
            },
        )
        g["total_lines"] += 1
        qty_ord = int(r.get("qty_ordered") or 1)
        qty_rec = int(r.get("qty_received") or 0)
        if state in (40, 50) or qty_rec >= qty_ord:
            g["received_lines"] += 1
        else:
            g["remaining_lines"] += 1

    for po, g in groups.items():
        g["fully_received"] = g["total_lines"] > 0 and g["remaining_lines"] == 0
        if g["fully_received"] and g["is_tracked_po"]:
            g["po_ready_message"] = (
                f"PO {po} fully received ({g['total_lines']}/{g['total_lines']} lines) "
                "— ready to close out / match supplier invoice."
            )
    return groups


def _clean_h_set(codes: list[str] | None) -> set[str]:
    return {
        str(c).strip().upper()
        for c in (codes or [])
        if str(c).strip() and str(c).strip().lower() != "not classified"
    }


def _build_discrepancy(
    bottle_profile: dict[str, Any],
    vendor_item: dict[str, Any] | None,
) -> dict[str, Any]:
    bottle_summary = {
        "ghs_signal": bottle_profile["ghs_signal"],
        "h_statements": bottle_profile["h_statements"],
        "ghs_words": bottle_profile["ghs_words"],
        "storage_temp": bottle_profile["req_temp"],
        "class_label": bottle_profile["class_label"],
        "default_storage_id": bottle_profile["default_storage_id"],
        "default_storage_short": bottle_profile["default_storage_short"],
    }
    if vendor_item is None:
        return {
            "has_discrepancy": False,
            "fields": [],
            "bottle_stricter": False,
            "bottle": bottle_summary,
            "vendor": None,
        }

    vp = vendor_item["profile"]
    vendor_summary = {
        "vendor_item_id": int(vendor_item["id"]),
        "vendor_title": vendor_item["title"],
        "ghs_signal": vp["ghs_signal"],
        "h_statements": vp["h_statements"],
        "ghs_words": vp["ghs_words"],
        "storage_temp": vp["req_temp"],
        "class_label": vp["class_label"],
        "default_storage_id": vp["default_storage_id"],
        "default_storage_short": vp["default_storage_short"],
        "sds_drive_url": vendor_item.get("sds_drive_url") or "",
    }

    fields: list[str] = []
    b_sig = str(bottle_profile["ghs_signal"] or "None")
    v_sig = str(vp["ghs_signal"] or "None")
    if b_sig != v_sig:
        fields.append("ghs_signal")

    b_h = _clean_h_set(bottle_profile["h_statements"])
    v_h = _clean_h_set(vp["h_statements"])
    if b_h != v_h:
        fields.append("h_statements")

    if str(bottle_profile["req_temp"] or "RT") != str(vp["req_temp"] or "RT"):
        fields.append("storage_temp")

    if bottle_profile["default_storage_id"] != vp["default_storage_id"]:
        fields.append("storage_location")

    bottle_stricter = (
        _GHS_RANK.get(b_sig, 0) > _GHS_RANK.get(v_sig, 0)
        or bool(b_h - v_h)
    )
    return {
        "has_discrepancy": bool(fields),
        "fields": fields,
        "bottle_stricter": bottle_stricter,
        "bottle": bottle_summary,
        "vendor": vendor_summary,
    }


def _synthetic_gef(storage_temp: Any, ghs_signal: Any, h_statements: Any) -> dict[str, Any]:
    if isinstance(h_statements, str):
        h_list = [h.strip() for h in re.split(r"[,;\s]+", h_statements) if h.strip()]
    elif isinstance(h_statements, list):
        h_list = [str(h).strip() for h in h_statements if str(h).strip()]
    else:
        h_list = []
    return {
        "Storage condition": {"value": _normalize_storage_temp(storage_temp)},
        "ghs_signal": {"value": _normalize_ghs_signal(ghs_signal)},
        "h_statements": {"value": h_list or ["Not classified"]},
    }


async def extract_label_with_litellm(media_data_urls: str | list[str], actor_email: str = "") -> dict[str, Any]:
    if not LITELLM_API_KEY and _llm_transport is None:
        raise LlmError("INVENTORY_LITELLM_API_KEY is not configured on this server.")
    llm_base = LITELLM_URL or ("https://llm.example.org" if _llm_transport is not None else "")
    if not llm_base:
        raise LlmError("INVENTORY_LITELLM_URL is not configured on this server.")

    urls = [media_data_urls.strip()] if isinstance(media_data_urls, str) else [str(u or "").strip() for u in media_data_urls]
    urls = [u for u in urls if u]
    if not urls:
        raise ValueError("At least one data:image/... or data:video/... base64 URL is required.")
    if len(urls) > MAX_RECEIVE_MEDIA_ITEMS:
        raise ValueError(f"At most {MAX_RECEIVE_MEDIA_ITEMS} media items can be submitted at once.")

    total_len = 0
    has_video = False
    for idx, url in enumerate(urls, start=1):
        kind, _mime, _ext, _raw = _parse_media_data_url(url)
        if kind == "video":
            has_video = True
            if len(url) > MAX_RECEIVE_VIDEO_DATA_URL_BYTES:
                raise ValueError(f"Video #{idx} exceeds the 15 MB limit; record a shorter clip or take multiple photos.")
        elif len(url) > MAX_RECEIVE_IMAGE_DATA_URL_BYTES:
            raise ValueError(f"Image #{idx} exceeds the 8 MB limit.")
        total_len += len(url)
    if total_len > MAX_RECEIVE_TOTAL_MEDIA_BYTES:
        raise ValueError("Combined media exceeds the 18 MB upload limit; remove a file or record a shorter clip.")

    snap = await get_inventory_snapshot()
    vendor_items: list[dict[str, Any]] = snap.get("vendor_items") or []
    vendor_by_id: dict[int, dict[str, Any]] = {int(v["id"]): v for v in vendor_items}
    vendor_lines = "\n".join(
        f"{v['id']} | {v['title']} | {v.get('catalog_number') or ''}" for v in vendor_items
    )

    system_prompt = (
        "You are a laboratory chemical & reagent receiving assistant. "
        "Extract structured label information from the photo(s) and/or video(s) of a chemical bottle, reagent kit, or delivery slip. "
        "Combine details across all provided views (for example substance name on the front, lot number and expiry on the back or cap, "
        "GHS hazards on the side, or SKU details on a packing slip). "
        "Return ONLY valid JSON with these keys:\n"
        "- substance_name (string)\n"
        "- supplier (string)\n"
        "- catalog_number (string)\n"
        "- lot_number (string)\n"
        "- quantity_value (string, numeric amount without unit if possible)\n"
        "- quantity_unit (string, e.g. g, kg, mL, L)\n"
        "- expiry (string, YYYY-MM-DD or empty string)\n"
        '- storage_temp (one of "RT", "4", "-20", "-80")\n'
        '- ghs_signal (one of "None", "Warning", "Danger")\n'
        '- h_statements (array of H-code strings like ["H314"])\n'
        "- matched_vendor_item_id (integer ID from the provided vendor list ONLY if confident match, else null)\n"
        "- notes (string, concise extra details such as purity, grade, CAS)"
    )
    user_prompt = (
        "Extract the chemical/reagent details from the attached label photo(s) and/or video(s).\n\n"
        "Existing eLabFTW vendor items (id | title | catalog_number):\n"
        f"{vendor_lines or '(none)'}"
    )

    id_token = await _get_litellm_id_token()
    if id_token:
        # Cloud Run IAM takes Authorization, so LiteLLM reads its key from its alternative header.
        headers: dict[str, str] = {"Authorization": f"Bearer {id_token}", "X-Litellm-Key": f"Bearer {LITELLM_API_KEY}"}
    else:
        headers = {"Authorization": f"Bearer {LITELLM_API_KEY}"}

    user_content: list[dict[str, Any]] = [{"type": "text", "text": user_prompt}]
    for url in urls:
        user_content.append({"type": "image_url", "image_url": {"url": url}})

    payload: dict[str, Any] = {
        "model": LITELLM_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
        "response_format": {"type": "json_object"},
        "temperature": 0.1,
        "max_tokens": LITELLM_MAX_TOKENS,
    }
    if LITELLM_REASONING_EFFORT:
        payload["reasoning_effort"] = LITELLM_REASONING_EFFORT

    finish_reason: str | None = None
    usage: dict[str, Any] = {}
    raw_text = ""
    try:
        async with httpx.AsyncClient(timeout=90.0 if has_video else 45.0, transport=_llm_transport) as lc:
            resp = await lc.post(f"{llm_base}/v1/chat/completions", headers=headers, json=payload)
            if resp.is_error:
                raise LlmError(f"LiteLLM gateway returned {resp.status_code}: {resp.text[:300]}")
            data = resp.json()

        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        choice = data["choices"][0]
        finish_reason = choice.get("finish_reason")
        raw_text = str(choice["message"].get("content") or "").strip()
        if raw_text.startswith("```"):
            raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text)
            raw_text = re.sub(r"\s*```$", "", raw_text).strip()
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            if finish_reason == "length":
                raise LlmError(
                    f"LiteLLM response truncated at max_tokens={LITELLM_MAX_TOKENS} (finish_reason=length): {exc}"
                ) from exc
            raise LlmError(f"LiteLLM returned invalid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise LlmError(f"LiteLLM returned non-object JSON ({type(parsed).__name__}).")
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Label extraction failed (model=%s, finish_reason=%s, usage=%s, raw_preview=%r): %s",
            LITELLM_MODEL,
            finish_reason,
            usage,
            raw_text[:300],
            exc,
        )
        await _archive_extraction(
            urls,
            actor_email=actor_email,
            status="error",
            finish_reason=finish_reason,
            usage=usage,
            raw_text=raw_text,
            error=str(exc),
        )
        raise

    raw_vid = parsed.get("matched_vendor_item_id")
    matched_vid: int | None = None
    if raw_vid is not None and str(raw_vid).strip().isdigit():
        cand = int(str(raw_vid).strip())
        if cand in vendor_by_id:
            matched_vid = cand

    h_raw = parsed.get("h_statements") or []
    if isinstance(h_raw, str):
        h_list = [h.strip() for h in re.split(r"[,;\s]+", h_raw) if h.strip()]
    elif isinstance(h_raw, list):
        h_list = [str(h).strip() for h in h_raw if str(h).strip()]
    else:
        h_list = []

    extracted = {
        "substance_name": str(parsed.get("substance_name") or "").strip(),
        "supplier": str(parsed.get("supplier") or "").strip(),
        "catalog_number": str(parsed.get("catalog_number") or "").strip(),
        "lot_number": str(parsed.get("lot_number") or "").strip(),
        "quantity_value": str(parsed.get("quantity_value") or "").strip(),
        "quantity_unit": str(parsed.get("quantity_unit") or "").strip(),
        "expiry": str(parsed.get("expiry") or "").strip(),
        "storage_temp": _normalize_storage_temp(parsed.get("storage_temp")),
        "ghs_signal": _normalize_ghs_signal(parsed.get("ghs_signal")),
        "h_statements": h_list,
        "matched_vendor_item_id": matched_vid,
        "notes": str(parsed.get("notes") or "").strip(),
    }

    await _archive_extraction(
        urls,
        actor_email=actor_email,
        status="ok",
        finish_reason=finish_reason,
        usage=usage,
        raw_text=raw_text,
        extracted=extracted,
    )

    bottle_gef = _synthetic_gef(extracted["storage_temp"], extracted["ghs_signal"], extracted["h_statements"])
    bottle_profile = classify_governing_profile(
        extracted["substance_name"] or "New reagent",
        4,
        extracted["substance_name"] or "New reagent",
        bottle_gef,
    )

    if matched_vid is not None:
        v_item = vendor_by_id[matched_vid]
        discrepancy = _build_discrepancy(bottle_profile, v_item)
        if discrepancy["bottle_stricter"]:
            profile = bottle_profile
            default_hazard_source = "bottle"
        else:
            profile = v_item["profile"]
            default_hazard_source = "vendor"
    else:
        discrepancy = _build_discrepancy(bottle_profile, None)
        profile = bottle_profile
        default_hazard_source = "bottle"

    return {
        "extracted": extracted,
        "suggested_storage_id": profile["default_storage_id"],
        "suggested_storage_short": profile["default_storage_short"],
        "suggested_apriltag_id": snap.get("next_apriltag_id"),
        "profile": profile,
        "discrepancy": discrepancy,
        "default_hazard_source": default_hazard_source,
        "model_alias": LITELLM_MODEL,
    }


async def create_received_batch(payload: dict[str, Any], actor_email: str) -> dict[str, Any]:
    substance_name = str(payload.get("substance_name") or "").strip()
    if not substance_name:
        raise ValueError("substance_name is required.")

    raw_sid = payload.get("storage_id")
    try:
        storage_id = int(raw_sid)
    except (TypeError, ValueError) as exc:
        raise ValueError("storage_id is required and must be an integer.") from exc
    if storage_id not in STORAGE_BY_ID:
        raise ValueError(f"Unknown storage_id={storage_id}.")
    unit = STORAGE_BY_ID[storage_id]

    snap = await get_inventory_snapshot()
    vendor_by_id = {int(v["id"]): v for v in (snap.get("vendor_items") or [])}

    raw_vid = payload.get("vendor_item_id")
    vendor_item_id: int | None = None
    if raw_vid is not None and str(raw_vid).strip() != "":
        try:
            vendor_item_id = int(raw_vid)
        except (TypeError, ValueError) as exc:
            raise ValueError("vendor_item_id must be an integer.") from exc

    raw_hazard_source = str(payload.get("hazard_source") or "").strip().lower()
    if raw_hazard_source not in ("bottle", "vendor"):
        hazard_source = "vendor" if (vendor_item_id is not None and vendor_item_id in vendor_by_id) else "bottle"
    else:
        hazard_source = raw_hazard_source
    update_vendor_item = bool(payload.get("update_vendor_item"))

    if hazard_source == "vendor" and vendor_item_id is not None and vendor_item_id in vendor_by_id:
        profile = vendor_by_id[vendor_item_id]["profile"]
    else:
        gef = _synthetic_gef(
            payload.get("storage_temp"),
            payload.get("ghs_signal"),
            payload.get("h_statements"),
        )
        profile = classify_governing_profile(substance_name, 4, substance_name, gef)

    sds_url = (
        vendor_by_id[vendor_item_id].get("sds_drive_url") or ""
        if vendor_item_id is not None and vendor_item_id in vendor_by_id
        else ""
    )

    ok, errs = validate_storage_assignment(profile, unit, substance_name)
    if not ok:
        raise ValueError("COSHH / Storage safety check blocked batch creation: " + " | ".join(errs))

    raw_tag = payload.get("apriltag_id")
    apriltag_id: int | None = None
    if raw_tag is not None and str(raw_tag).strip() != "":
        try:
            apriltag_id = int(raw_tag)
        except (TypeError, ValueError) as exc:
            raise ValueError("apriltag_id must be an integer.") from exc

    raw_count = payload.get("bottle_count")
    try:
        bottle_count = max(1, min(20, int(raw_count))) if raw_count is not None and str(raw_count).strip() != "" else 1
    except (TypeError, ValueError) as exc:
        raise ValueError("bottle_count must be an integer between 1 and 20.") from exc

    raw_proc_inc = payload.get("procurement_qty_increment")
    if raw_proc_inc is not None and str(raw_proc_inc).strip() != "":
        try:
            procurement_qty_increment = max(0, min(50, int(raw_proc_inc)))
        except (TypeError, ValueError) as exc:
            raise ValueError("procurement_qty_increment must be an integer.") from exc
    else:
        procurement_qty_increment = 1

    next_num = int(snap.get("next_batch_number") or 1)
    active_tags = {int(k) for k, v in (snap.get("tags") or {}).items() if not v.get("retired")}
    allocated_tags: list[int | None] = []
    if apriltag_id is not None:
        allocated_tags.append(apriltag_id)
        active_tags.add(apriltag_id)
    for _ in range(bottle_count - len(allocated_tags)):
        if apriltag_id is None:
            allocated_tags.append(None)
        else:
            nxt = next((tid for tid in range(POOL_CHEMICAL[0], POOL_CHEMICAL[1] + 1) if tid not in active_tags), None)
            allocated_tags.append(nxt)
            if nxt is not None:
                active_tags.add(nxt)

    code = f"BCH-{next_num:03d}"

    quantity_value = str(payload.get("quantity_value") or "").strip()
    quantity_unit = str(payload.get("quantity_unit") or "").strip()
    qty_display = f"{quantity_value} {quantity_unit}".strip() if quantity_value else ""
    title = f"{code} — {substance_name} ({qty_display})" if qty_display else f"{code} — {substance_name}"

    lot_number = str(payload.get("lot_number") or "").strip()
    expiry = str(payload.get("expiry") or "").strip()
    container_state = str(payload.get("container_state") or "Unopened stock").strip() or "Unopened stock"
    supplier = str(payload.get("supplier") or "").strip()
    catalog_number = str(payload.get("catalog_number") or "").strip()
    notes = str(payload.get("notes") or "").strip()
    media_data_urls = _collect_media_data_urls(payload)
    if len(media_data_urls) > MAX_RECEIVE_MEDIA_ITEMS:
        raise ValueError(f"At most {MAX_RECEIVE_MEDIA_ITEMS} media attachments can be uploaded at once.")
    media_payloads = _build_media_upload_payloads(media_data_urls, prefix="arrival_", strict=False)

    extra_fields: dict[str, Any] = {
        "lot_number": {"type": "text", "value": lot_number},
        "expiry": {"type": "date", "value": expiry},
        "opened_date": {"type": "date", "value": ""},
        "apriltag_id": {"type": "text", "value": str(apriltag_id) if apriltag_id is not None else ""},
        "nfc_tag_uid": {"type": "text", "value": ""},
        "tare_weight_g": {"type": "number", "value": ""},
        "container_state": {
            "type": "select",
            "value": container_state,
            "options": [
                "Unopened stock",
                "In cabinet / location",
                "Out on bench",
                "In use (process)",
                "Low / reorder",
                "Empty / disposed",
            ],
        },
        "initial_gross_weight_g": {"type": "number", "value": ""},
        "current_gross_weight_g": {"type": "number", "value": ""},
        "storage_location": {
            "type": "select",
            "value": str(unit["full_path"]),
            "options": [str(unit["full_path"])],
        },
        "initial_net_qty": {"type": "number", "value": quantity_value, "unit": quantity_unit},
        "current_quantity": {"type": "number", "value": quantity_value, "unit": quantity_unit},
    }
    if vendor_item_id is not None:
        extra_fields["vendor_item"] = {"type": "items", "value": vendor_item_id}

    if not ELAB_API_KEY:
        existing_ids = [int(k) for k in snap.get("by_item_id", {}) if str(k).isdigit()]
        created_batches: list[dict[str, Any]] = []
        base_id = max(existing_ids + [9000])
        for idx in range(bottle_count):
            b_num = next_num + idx
            b_code = f"BCH-{b_num:03d}"
            b_title = f"{b_code} — {substance_name} ({qty_display})" if qty_display else f"{b_code} — {substance_name}"
            b_tag = allocated_tags[idx]
            b_id = base_id + idx + 1
            rec = {
                "tag_id": b_tag,
                "pool": "chemical" if vendor_item_id is not None else "batch",
                "item_id": b_id,
                "category": _cat("batch") or 4,
                "code": b_code,
                "title": b_title,
                "substance_name": substance_name,
                "quantity": qty_display,
                "lot_number": lot_number,
                "arrived_or_prepared": time.strftime("%Y-%m-%d"),
                "expiry": expiry,
                "container_state": container_state,
                "status_id": _status("verified"),
                "retired": False,
                "current_storage_id": storage_id,
                "current_storage_path": str(unit["full_path"]),
                "current_storage_short": short_location_name(str(unit["full_path"])),
                "current_storage_tag_id": unit.get("apriltag_id"),
                "home_valid": True,
                "home_errors": [],
                "elab_url": _elab_item_url(b_id),
                "profile": profile,
            }
            snap["by_item_id"][str(b_id)] = rec
            if b_tag is not None:
                snap["tags"][str(b_tag)] = rec
                snap["items"].append(rec)
            created_batches.append({
                "item_id": b_id,
                "code": b_code,
                "title": b_title,
                "apriltag_id": b_tag,
                "elab_url": rec["elab_url"],
            })
        snap["next_batch_number"] = next_num + bottle_count
        live_tags = {int(k) for k, v in snap["tags"].items() if not v.get("retired")}
        snap["next_apriltag_id"] = next(
            (tid for tid in range(POOL_CHEMICAL[0], POOL_CHEMICAL[1] + 1) if tid not in live_tags),
            None,
        )
        first = created_batches[0]
        return {
            "ok": True,
            "item_id": first["item_id"],
            "code": first["code"],
            "title": first["title"],
            "apriltag_id": first["apriltag_id"],
            "bottle_count": bottle_count,
            "created_batches": created_batches,
            "storage_id": storage_id,
            "storage_short": short_location_name(str(unit["full_path"])),
            "storage_full_path": str(unit["full_path"]),
            "ghs_signal": profile["ghs_signal"],
            "h_statements": profile["h_statements"],
            "ghs_words": profile["ghs_words"],
            "class_label": profile["class_label"],
            "sds_url": sds_url,
            "hazard_source": hazard_source,
            "vendor_item_updated": False,
            "procurement_updated": None,
            "po_status": None,
            "elab_url": first["elab_url"],
            "photo_uploaded": False,
            "attachments_uploaded": 0,
            "attachments_total": len(media_payloads),
            "persisted": "memory",
        }

    attachments_uploaded = 0
    vendor_item_updated = False
    procurement_updated: dict[str, Any] | None = None
    po_status: dict[str, Any] | None = None
    created_batches = []

    try:
        qty_num = float(quantity_value) if quantity_value else 1.0
    except ValueError:
        qty_num = 1.0

    async with _elab_client() as c:
        vendor_live: dict[str, Any] | None = None
        vendor_compound_ids: list[int] = []
        if vendor_item_id is not None:
            vr = await c.get(f"/items/{vendor_item_id}")
            if vr.status_code == 200:
                vendor_live = vr.json()
                vendor_compound_ids = [
                    int(cl["id"])
                    for cl in (vendor_live.get("compounds_links") or [])
                    if str(cl.get("id") or "").isdigit()
                ]
            elif vendor_item_id in vendor_by_id:
                vendor_compound_ids = list(vendor_by_id[vendor_item_id].get("compound_ids") or [])

        for idx in range(bottle_count):
            b_num = next_num + idx
            b_code = f"BCH-{b_num:03d}"
            b_title = f"{b_code} — {substance_name} ({qty_display})" if qty_display else f"{b_code} — {substance_name}"
            b_tag = allocated_tags[idx]
            b_ef = json.loads(json.dumps(extra_fields))
            b_ef["apriltag_id"] = {"type": "text", "value": str(b_tag) if b_tag is not None else ""}

            cr = await c.post("/items", json={"template": _tpl("batch")})
            if cr.is_error:
                raise ElabError(f"eLabFTW POST /items failed with {cr.status_code}: {cr.text[:200]}")
            loc = cr.headers.get("Location") or cr.headers.get("location") or ""
            if loc and loc.rstrip("/").split("/")[-1].isdigit():
                b_id = int(loc.rstrip("/").split("/")[-1])
            else:
                b_id = int(cr.json()["id"])

            pr = await c.patch(
                f"/items/{b_id}",
                json={
                    "category": _cat("batch") or 4,
                    "title": b_title,
                    "status": _status("verified"),
                    "metadata": json.dumps({"extra_fields": b_ef}),
                },
            )
            if pr.is_error:
                raise ElabError(f"eLabFTW PATCH /items/{b_id} failed with {pr.status_code}: {pr.text[:200]}")

            if vendor_item_id is not None:
                # eLabFTW requires a JSON body ({}) + Content-Type: application/json on POST link endpoints.
                lr = await c.post(f"/items/{b_id}/items_links/{vendor_item_id}", json={})
                if lr.is_error:
                    logger.warning("eLabFTW link /items/%s/items_links/%s failed: %s", b_id, vendor_item_id, lr.status_code)
                for cid in vendor_compound_ids:
                    clr = await c.post(f"/items/{b_id}/compounds_links/{cid}", json={})
                    if clr.is_error:
                        logger.warning("eLabFTW compound link /items/%s/compounds_links/%s failed: %s", b_id, cid, clr.status_code)

            ctr = await c.post(
                f"/items/{b_id}/containers/{storage_id}",
                json={"action": "create", "qty_stored": qty_num, "qty_unit": quantity_unit or "units"},
            )
            if ctr.is_error:
                logger.warning("eLabFTW container /items/%s/containers/%s failed: %s", b_id, storage_id, ctr.status_code)

            for media_payload in media_payloads:
                try:
                    ur = await c.post(f"/items/{b_id}/uploads", files={"file": media_payload}, timeout=60.0)
                    if ur.is_error:
                        logger.warning("Media upload %s to item #%s returned %s", media_payload[0], b_id, ur.status_code)
                    elif idx == 0:
                        attachments_uploaded += 1
                except Exception as e:  # noqa: BLE001
                    logger.warning("Media upload %s to item #%s failed: %s", media_payload[0], b_id, e)

            comment_parts = [f"[nventory] Received new batch by {actor_email}."]
            if bottle_count > 1:
                comment_parts.append(f"Multi-pack unit {idx + 1}/{bottle_count}")
            if supplier:
                comment_parts.append(f"Supplier: {supplier}")
            if catalog_number:
                comment_parts.append(f"Catalog #: {catalog_number}")
            if hazard_source == "bottle" and vendor_item_id is not None:
                comment_parts.append(
                    f"Hazard source: Bottle label ({profile['ghs_signal']} {', '.join(profile['h_statements']) or 'Non-hazardous'})"
                )
            if notes:
                comment_parts.append(f"Notes: {notes}")
            await c.post(f"/items/{b_id}/comments", json={"comment": " | ".join(comment_parts)})

            created_batches.append({
                "item_id": b_id,
                "code": b_code,
                "title": b_title,
                "apriltag_id": b_tag,
                "elab_url": _elab_item_url(b_id),
            })

        if update_vendor_item and hazard_source == "bottle" and vendor_item_id is not None and vendor_live is not None:
            v_meta = vendor_live.get("metadata_decoded") or {"extra_fields": {}}
            v_ef = v_meta.setdefault("extra_fields", {})
            v_ef["ghs_signal"] = {
                "type": "select",
                "value": profile["ghs_signal"],
                "options": ["None", "Warning", "Danger"],
                "description": "GHS Signal Word from SDS section 2",
            }
            h_vals = list(profile["h_statements"]) or ["Not classified"]
            if "h_statements" in v_ef and isinstance(v_ef["h_statements"], dict):
                v_ef["h_statements"]["value"] = h_vals
            else:
                v_ef["h_statements"] = {"type": "select", "value": h_vals, "allow_multi_values": True}
            new_fp = str(unit["full_path"])
            if "storage_class" in v_ef and isinstance(v_ef["storage_class"], dict):
                opts = list(v_ef["storage_class"].get("options") or [])
                if new_fp not in opts:
                    opts.append(new_fp)
                    v_ef["storage_class"]["options"] = opts
                v_ef["storage_class"]["value"] = new_fp
            vpr = await c.patch(f"/items/{vendor_item_id}", json={"metadata": json.dumps(v_meta)})
            if not vpr.is_error:
                vendor_item_updated = True
                await c.post(
                    f"/items/{vendor_item_id}/comments",
                    json={
                        "comment": (
                            f"[nventory] Updated GHS/storage from bottle label on {code} by {actor_email}: "
                            f"signal={profile['ghs_signal']}, H={h_vals}, storage='{new_fp}'."
                        )
                    },
                )
            else:
                logger.warning("Vendor item #%s PATCH failed: %s", vendor_item_id, vpr.status_code)

        # Best-effort: increment matching open eLabFTW procurement request (team.php?tab=3)
        if vendor_item_id is not None and procurement_qty_increment > 0:
            try:
                pr_list_resp = await c.get(f"/teams/{_team_id()}/procurement_requests")
                if pr_list_resp.status_code == 200:
                    reqs = pr_list_resp.json()
                    if isinstance(reqs, list):
                        open_matches = [
                            r
                            for r in reqs
                            if int(r.get("entity_id") or 0) == vendor_item_id
                            and int(r.get("state") or 0) in (10, 20, 30)
                            and int(r.get("qty_received") or 0) < int(r.get("qty_ordered") or 0)
                        ]
                        open_matches.sort(key=lambda r: int(r.get("id") or 0))
                        if open_matches:
                            target_pr = open_matches[0]
                            pr_id = int(target_pr["id"])
                            qty_ord = int(target_pr.get("qty_ordered") or 1)
                            new_qty = min(qty_ord, int(target_pr.get("qty_received") or 0) + procurement_qty_increment)
                            new_state = 40 if new_qty >= qty_ord else 30
                            upd = await c.patch(
                                f"/teams/{_team_id()}/procurement_requests/{pr_id}",
                                json={"qty_received": new_qty, "state": new_state},
                            )
                            if not upd.is_error:
                                target_pr["qty_received"] = new_qty
                                target_pr["state"] = new_state
                                po_ref = _parse_po_ref(target_pr.get("body"))
                                po_summary = _compute_po_summary(reqs)
                                po_status = po_summary.get(po_ref)
                                procurement_updated = {
                                    "id": pr_id,
                                    "qty_received": new_qty,
                                    "qty_ordered": qty_ord,
                                    "state": new_state,
                                    "po_ref": po_ref,
                                }
                            else:
                                logger.warning(
                                    "Procurement request #%s PATCH failed: %s", pr_id, upd.status_code
                                )
            except Exception as e:  # noqa: BLE001
                logger.warning("Procurement request sync for vendor_item #%s failed: %s", vendor_item_id, e)

    await get_inventory_snapshot(force_refresh=True)
    first = created_batches[0]
    return {
        "ok": True,
        "item_id": first["item_id"],
        "code": first["code"],
        "title": first["title"],
        "apriltag_id": first["apriltag_id"],
        "bottle_count": bottle_count,
        "created_batches": created_batches,
        "storage_id": storage_id,
        "storage_short": short_location_name(str(unit["full_path"])),
        "storage_full_path": str(unit["full_path"]),
        "ghs_signal": profile["ghs_signal"],
        "h_statements": profile["h_statements"],
        "ghs_words": profile["ghs_words"],
        "class_label": profile["class_label"],
        "sds_url": sds_url,
        "hazard_source": hazard_source,
        "vendor_item_updated": vendor_item_updated,
        "procurement_updated": procurement_updated,
        "po_status": po_status,
        "elab_url": first["elab_url"],
        "photo_uploaded": attachments_uploaded > 0,
        "attachments_uploaded": attachments_uploaded,
        "attachments_total": len(media_payloads),
        "persisted": "elabftw",
    }


# --- HTTP Route Handlers ----------------------------------------------------------------------


def _email(request: Request) -> str:
    return request.scope["state"]["email"]


async def index(request: Request):
    return FileResponse(STATIC / "index.html")


async def detector_js(request: Request):
    return FileResponse(STATIC / "apriltag_detector.js", media_type="application/javascript")


async def custom_logo(request: Request):
    if CUSTOM_LOGO_PATH and Path(CUSTOM_LOGO_PATH).is_file():
        p = Path(CUSTOM_LOGO_PATH)
        mt = "image/svg+xml" if p.suffix.lower() == ".svg" else "image/png"
        return FileResponse(p, media_type=mt)
    return Response(status_code=404)


async def whoami(request: Request):
    e = _email(request)
    return JSONResponse({"email": e, "name": display_name(e)})


async def api_tag_codes(request: Request):
    return JSONResponse({"family": "tag36h11", "codes_36bit": APRILTAG_CODES})


async def bootstrap(request: Request):
    force = request.query_params.get("refresh") == "1"
    snap = await get_inventory_snapshot(force_refresh=force)
    e = _email(request)
    vendor_items_summary = [
        {
            "id": v["id"],
            "title": v["title"],
            "catalog_number": v["catalog_number"],
            "storage_temp": v["storage_temp"],
            "ghs_signal": v["ghs_signal"],
            "h_statements": v["h_statements"],
            "ghs_words": v["ghs_words"],
            "class_label": v["class_label"],
            "default_storage_id": v["default_storage_id"],
            "default_storage_short": v["default_storage_short"],
            "sds_drive_url": v["sds_drive_url"],
            "sds_version_date": v["sds_version_date"],
            "elab_url": v["elab_url"],
        }
        for v in (snap.get("vendor_items") or [])
    ]
    return JSONResponse(
        {
            "me": {"email": e, "name": display_name(e)},
            "app_title": APP_TITLE,
            "has_custom_logo": bool(CUSTOM_LOGO_PATH and Path(CUSTOM_LOGO_PATH).is_file()),
            "elab_web_url": ELAB_WEB_URL,
            "family": "tag36h11",
            "codes_36bit": APRILTAG_CODES,
            "pools": {
                "equipment": list(POOL_EQUIPMENT),
                "location": list(POOL_LOCATION),
                "vessel": list(POOL_VESSEL),
                "chemical": list(POOL_CHEMICAL),
            },
            "live_source": snap["live_source"],
            "fetched_at": snap["fetched_at"],
            "tags": snap["tags"],
            "locations": snap["locations"],
            "items": snap["items"],
            "vendor_items": vendor_items_summary,
            "next_apriltag_id": snap.get("next_apriltag_id"),
            "next_batch_number": snap.get("next_batch_number"),
            "llm_configured": bool(LITELLM_API_KEY),
            "printer_configured": printer_configured(),
        }
    )


async def api_evaluate_scene(request: Request):
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    detections = body.get("detections")
    if not isinstance(detections, list):
        return JSONResponse({"detail": "Send detections as a list of {tag_id, cx, cy}."}, status_code=400)
    pinned_sid = body.get("pinned_storage_id")
    if pinned_sid is not None:
        try:
            pinned_sid = int(pinned_sid)
        except (TypeError, ValueError):
            pinned_sid = None
    target_query = str(body.get("target_query") or "")
    snap = await get_inventory_snapshot()
    result = evaluate_scene(snap, detections, pinned_storage_id=pinned_sid, target_query=target_query)
    return JSONResponse(result)


async def api_decode_bits(request: Request):
    try:
        body = await request.json()
        bits = int(body["bits"])
        max_h = int(body.get("max_hamming", 2))
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Provide integer 'bits'."}, status_code=400)
    match = decode_tag36h11_bits(bits, max_hamming=max_h)
    if not match:
        return JSONResponse({"matched": False}, status_code=200)
    snap = await get_inventory_snapshot()
    tag_info = snap["tags"].get(str(match["tag_id"]))
    return JSONResponse({"matched": True, **match, "info": tag_info})


async def api_item_action(request: Request):
    item_id = int(request.path_params["item_id"])
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    action = str(body.get("action") or "").strip()
    storage_id = body.get("storage_id")
    if storage_id is not None:
        try:
            storage_id = int(storage_id)
        except (TypeError, ValueError):
            return JSONResponse({"detail": "storage_id must be an integer."}, status_code=400)
    reason = str(body.get("reason") or "").strip()
    try:
        res = await perform_item_action(item_id, action, _email(request), storage_id=storage_id, reason=reason)
        return JSONResponse(res)
    except ValueError as e:
        return JSONResponse({"detail": str(e)}, status_code=400)
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)


async def api_receive_extract(request: Request):
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    try:
        media_data_urls = _collect_media_data_urls(body)
        res = await extract_label_with_litellm(media_data_urls, actor_email=_email(request))
        return JSONResponse(res)
    except json.JSONDecodeError as e:
        logger.warning("api_receive_extract JSONDecodeError: %s", e)
        return JSONResponse({"detail": f"LiteLLM extraction failed: {e}"}, status_code=502)
    except ValueError as e:
        logger.warning("api_receive_extract validation error: %s", e)
        return JSONResponse({"detail": str(e)}, status_code=400)
    except LlmError as e:
        status = 503 if "not configured" in str(e).lower() else 502
        logger.warning("api_receive_extract LlmError (%s): %s", status, e)
        return JSONResponse({"detail": str(e)}, status_code=status)
    except (httpx.HTTPError, KeyError, IndexError) as e:
        logger.warning("api_receive_extract upstream error: %s: %s", type(e).__name__, e)
        return JSONResponse({"detail": f"LiteLLM extraction failed: {e}"}, status_code=502)


async def api_receive_create_batch(request: Request):
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    try:
        res = await create_received_batch(body, _email(request))
        return JSONResponse(res)
    except ValueError as e:
        logger.warning("api_receive_create_batch validation error: %s", e)
        return JSONResponse({"detail": str(e)}, status_code=400)
    except (ElabError, httpx.HTTPError) as e:
        logger.warning("api_receive_create_batch upstream error: %s", e)
        return JSONResponse({"detail": str(e)}, status_code=502)


async def _find_inventory_record(item_id: int) -> dict[str, Any] | None:
    snap = await get_inventory_snapshot()
    rec = snap["by_item_id"].get(str(item_id))
    if not rec:
        rec = next((it for it in snap.get("items", []) if it.get("item_id") == item_id), None)
    if not rec:
        snap = await get_inventory_snapshot(force_refresh=True)
        rec = snap["by_item_id"].get(str(item_id))
        if not rec:
            rec = next((it for it in snap.get("items", []) if it.get("item_id") == item_id), None)
    return rec


async def api_item_labels_preview(request: Request):
    item_id = int(request.path_params["item_id"])
    raw_body = await request.body()
    if raw_body:
        try:
            body = json.loads(raw_body)
        except Exception:  # noqa: BLE001
            return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"detail": "JSON body must be an object."}, status_code=400)
    else:
        body = {}

    rec = await _find_inventory_record(item_id)
    if not rec:
        return JSONResponse({"detail": f"Item #{item_id} not found."}, status_code=404)

    who = str(body.get("who") or "").strip() or initials_for_email(_email(request))
    include_apriltag = body.get("include_apriltag", True) is not False
    label_specs = build_item_labels(rec, who, include_apriltag=include_apriltag)
    configured = printer_configured()
    labels_out: list[dict[str, Any]] = []

    for spec in label_specs:
        if configured:
            try:
                fitted_design, image_data_url, overflows = await _preview_and_autofit_label(spec["design"])
                preview_error = None
            except (PrinterError, httpx.HTTPError) as e:
                fitted_design = spec["design"]
                image_data_url = None
                overflows = []
                preview_error = str(e)
        else:
            fitted_design = spec["design"]
            image_data_url = None
            overflows = []
            preview_error = "Printer service token not configured"

        labels_out.append(
            {
                "kind": spec["kind"],
                "title": spec["title"],
                "copies": spec["copies"],
                "design": fitted_design,
                "image_data_url": image_data_url,
                "overflows": overflows,
                "preview_error": preview_error,
            }
        )

    return JSONResponse(
        {
            "item_id": item_id,
            "code": rec["code"],
            "title": rec["title"],
            "printer_configured": configured,
            "printer_url": PRINTER_URL,
            "labels": labels_out,
        }
    )


async def api_item_labels_print(request: Request):
    if not printer_configured():
        return JSONResponse({"detail": "Printer service token not configured on this server."}, status_code=503)

    item_id = int(request.path_params["item_id"])
    raw_body = await request.body()
    if raw_body:
        try:
            body = json.loads(raw_body)
        except Exception:  # noqa: BLE001
            return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"detail": "JSON body must be an object."}, status_code=400)
    else:
        body = {}

    rec = await _find_inventory_record(item_id)
    if not rec:
        return JSONResponse({"detail": f"Item #{item_id} not found."}, status_code=404)

    who = str(body.get("who") or "").strip() or initials_for_email(_email(request))
    label_specs = build_item_labels(rec, who)

    kinds_param = body.get("kinds")
    if kinds_param is not None:
        if not isinstance(kinds_param, list):
            return JSONResponse({"detail": "kinds must be a list of label kinds."}, status_code=400)
        requested_kinds = {str(k) for k in kinds_param}
        selected = [s for s in label_specs if s["kind"] in requested_kinds]
    else:
        selected = label_specs

    if not selected:
        return JSONResponse({"detail": "No matching label kinds for this item."}, status_code=400)

    copies_override = body.get("copies") or {}
    if not isinstance(copies_override, dict):
        return JSONResponse({"detail": "copies must be an object mapping kind -> count."}, status_code=400)

    printed: list[dict[str, Any]] = []
    for spec in selected:
        try:
            fitted_design, _img, overflows = await _preview_and_autofit_label(spec["design"])
        except (PrinterError, httpx.HTTPError) as e:
            return JSONResponse({"detail": str(e)}, status_code=502)

        if overflows:
            return JSONResponse(
                {"detail": f"Refusing to print {spec['kind']} due to bounding-box overflow: {overflows}"},
                status_code=400,
            )

        raw_copies = copies_override.get(spec["kind"], spec["copies"])
        try:
            copies = max(1, min(10, int(raw_copies)))
        except (TypeError, ValueError):
            return JSONResponse({"detail": f"Invalid copies count for {spec['kind']}: {raw_copies!r}"}, status_code=400)

        try:
            await _printer_post("/api/print", {"design": fitted_design, "options": {"copies": copies}})
        except (PrinterError, httpx.HTTPError) as e:
            return JSONResponse({"detail": str(e)}, status_code=502)

        printed.append({"kind": spec["kind"], "title": spec["title"], "copies": copies})

    return JSONResponse(
        {
            "ok": True,
            "item_id": item_id,
            "code": rec["code"],
            "total_labels": sum(p["copies"] for p in printed),
            "printed": printed,
        }
    )


async def api_procurement_open(request: Request):
    """Return open eLabFTW procurement requests grouped with PO progress & SDS gate status."""
    snap = await get_inventory_snapshot()
    vendor_by_id = {int(v["id"]): v for v in (snap.get("vendor_items") or [])}
    if not ELAB_API_KEY:
        return JSONResponse({"open_requests": [], "po_summary": {}, "ready_pos": []})
    try:
        async with _elab_client() as c:
            r = await c.get(f"/teams/{_team_id()}/procurement_requests")
            if r.status_code != 200:
                return JSONResponse({"detail": f"eLabFTW returned {r.status_code}"}, status_code=502)
            all_reqs = r.json()
            if not isinstance(all_reqs, list):
                all_reqs = []
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)

    po_summary = _compute_po_summary(all_reqs)
    ready_pos = [g for g in po_summary.values() if g["fully_received"] and g["is_tracked_po"]]
    open_requests: list[dict[str, Any]] = []
    for pr in all_reqs:
        state = int(pr.get("state") or 0)
        qty_ord = int(pr.get("qty_ordered") or 1)
        qty_rec = int(pr.get("qty_received") or 0)
        if state not in (10, 20, 30) or qty_rec >= qty_ord:
            continue
        eid = int(pr.get("entity_id") or 0)
        v_item = vendor_by_id.get(eid)
        title = str(pr.get("entity_title") or (v_item["title"] if v_item else f"Item #{eid}"))
        is_cons = _is_consumable_item(v_item, title)
        sds_gate = (
            {"status": "ok", "warnings": [], "has_pdf_sds": True}
            if is_cons
            else _assess_vendor_sds_gate(v_item)
        )
        po_ref = _parse_po_ref(pr.get("body"))
        open_requests.append(
            {
                "id": int(pr["id"]),
                "entity_id": eid,
                "entity_title": title,
                "qty_ordered": qty_ord,
                "qty_received": qty_rec,
                "state": state,
                "state_human": pr.get("state_human") or ("Pending" if state == 10 else "Validated"),
                "body": pr.get("body") or "",
                "po_ref": po_ref,
                "is_consumable": is_cons,
                "sds_gate": sds_gate,
                "catalog_number": v_item.get("catalog_number") if v_item else "",
                "default_storage_id": v_item.get("default_storage_id") if v_item else None,
                "default_storage_short": v_item.get("default_storage_short") if v_item else "",
                "ghs_signal": v_item.get("ghs_signal") if v_item else "None",
                "h_statements": v_item.get("h_statements") if v_item else [],
                "sds_drive_url": v_item.get("sds_drive_url") if v_item else "",
                "sds_version_date": v_item.get("sds_version_date") if v_item else "",
            }
        )
    return JSONResponse(
        {
            "open_requests": open_requests,
            "po_summary": po_summary,
            "ready_pos": ready_pos,
        }
    )


async def api_procurement_receive_consumable(request: Request):
    """Mark a procurement request received without creating a BCH-NNN batch or burning an AprilTag."""
    pr_id = int(request.path_params["pr_id"])
    raw_body = await request.body()
    body = json.loads(raw_body) if raw_body else {}
    qty_inc = max(1, min(100, int(body.get("qty") or 1)))
    notes = str(body.get("notes") or "").strip()
    actor = _email(request)

    if not ELAB_API_KEY:
        return JSONResponse({"detail": "eLabFTW API key not configured."}, status_code=503)

    try:
        async with _elab_client() as c:
            r = await c.get(f"/teams/{_team_id()}/procurement_requests")
            if r.status_code != 200:
                return JSONResponse({"detail": f"eLabFTW returned {r.status_code}"}, status_code=502)
            all_reqs = r.json()
            target = next((x for x in all_reqs if int(x.get("id") or 0) == pr_id), None)
            if not target:
                return JSONResponse({"detail": f"Procurement request #{pr_id} not found."}, status_code=404)

            qty_ord = int(target.get("qty_ordered") or 1)
            new_qty = min(qty_ord, int(target.get("qty_received") or 0) + qty_inc)
            new_state = 40 if new_qty >= qty_ord else 30
            upd = await c.patch(
                f"/teams/{_team_id()}/procurement_requests/{pr_id}",
                json={"qty_received": new_qty, "state": new_state},
            )
            if upd.is_error:
                return JSONResponse({"detail": f"eLabFTW PATCH failed ({upd.status_code})"}, status_code=502)

            target["qty_received"] = new_qty
            target["state"] = new_state
            eid = int(target.get("entity_id") or 0)
            if eid:
                cm = f"[nventory] Received consumable (Procurement req #{pr_id}, {new_qty}/{qty_ord}) by {actor}."
                if notes:
                    cm += f" Notes: {notes}"
                await c.post(f"/items/{eid}/comments", json={"comment": cm})

            po_ref = _parse_po_ref(target.get("body"))
            po_summary = _compute_po_summary(all_reqs)
            return JSONResponse(
                {
                    "ok": True,
                    "id": pr_id,
                    "entity_id": eid,
                    "qty_received": new_qty,
                    "qty_ordered": qty_ord,
                    "state": new_state,
                    "po_ref": po_ref,
                    "po_status": po_summary.get(po_ref),
                }
            )
    except (ElabError, httpx.HTTPError, ValueError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)


async def api_procurement_create_request(request: Request):
    """Create a Pending procurement request in eLabFTW with a pre-order SDS/COSHH check."""
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    try:
        vendor_item_id = int(body["vendor_item_id"])
        qty_ordered = max(1, min(100, int(body.get("qty_ordered") or 1)))
    except (KeyError, TypeError, ValueError):
        return JSONResponse({"detail": "Provide integer vendor_item_id and qty_ordered."}, status_code=400)
    notes = str(body.get("notes") or "").strip()
    actor = _email(request)

    snap = await get_inventory_snapshot()
    v_by_id = {int(v["id"]): v for v in (snap.get("vendor_items") or [])}
    v_item = v_by_id.get(vendor_item_id)
    is_cons = _is_consumable_item(v_item, v_item["title"] if v_item else "")
    sds_gate = (
        {"status": "ok", "warnings": [], "has_pdf_sds": True}
        if is_cons
        else _assess_vendor_sds_gate(v_item)
    )

    if not ELAB_API_KEY:
        return JSONResponse({"ok": True, "id": 999, "sds_gate": sds_gate, "persisted": "memory"})

    warn_suffix = (
        f" [SDS/COSHH CHECK NEEDED: {'; '.join(sds_gate['warnings'])}]"
        if sds_gate["warnings"]
        else ""
    )
    req_body = f"[nventory] Requested by {actor}." + (f" {notes}" if notes else "") + warn_suffix
    try:
        async with _elab_client() as c:
            resp = await c.post(
                f"/teams/{_team_id()}/procurement_requests",
                json={"entity_id": vendor_item_id, "qty_ordered": qty_ordered, "body": req_body, "quote": 0},
            )
            if resp.is_error:
                return JSONResponse({"detail": f"eLabFTW returned {resp.status_code}"}, status_code=502)
            loc = resp.headers.get("Location") or resp.headers.get("location") or ""
            pr_id = int(loc.rstrip("/").split("/")[-1]) if loc and loc.rstrip("/").split("/")[-1].isdigit() else None
            if pr_id is None:
                try:
                    pr_id = int(resp.json().get("id") or 0) or None
                except Exception:  # noqa: BLE001
                    pr_id = None
            return JSONResponse({"ok": True, "id": pr_id, "sds_gate": sds_gate, "persisted": "elabftw"})
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)


async def api_audit_complete(request: Request):
    """Record the outcome of a physical shelf/location audit in eLabFTW."""
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    try:
        storage_id = int(body["storage_id"])
    except (KeyError, TypeError, ValueError):
        return JSONResponse({"detail": "storage_id must be an integer."}, status_code=400)
    if storage_id not in STORAGE_BY_ID:
        return JSONResponse({"detail": f"Unknown storage_id={storage_id}."}, status_code=400)

    found_ids = [int(x) for x in (body.get("found_item_ids") or []) if str(x).isdigit()]
    missing_ids = [int(x) for x in (body.get("missing_item_ids") or []) if str(x).isdigit()]
    unexpected_ids = [int(x) for x in (body.get("unexpected_item_ids") or []) if str(x).isdigit()]
    flag_missing = bool(body.get("flag_missing", True))
    actor = _email(request)
    unit = STORAGE_BY_ID[storage_id]
    fp = str(unit["full_path"])
    short_loc = short_location_name(fp)

    if not ELAB_API_KEY:
        snap = await get_inventory_snapshot()
        for iid in found_ids:
            rec = snap["by_item_id"].get(str(iid))
            if rec:
                rec["status_id"] = 1
        flagged = 0
        if flag_missing:
            for iid in missing_ids:
                rec = snap["by_item_id"].get(str(iid))
                if rec:
                    rec["status_id"] = 3
                    flagged += 1
        return JSONResponse(
            {
                "ok": True,
                "storage_id": storage_id,
                "storage_short": short_loc,
                "verified_count": len(found_ids),
                "flagged_missing_count": flagged,
                "unexpected_count": len(unexpected_ids),
                "persisted": "memory",
            }
        )

    verified = 0
    flagged = 0
    try:
        async with _elab_client() as c:
            for iid in found_ids:
                pr = await c.patch(f"/items/{iid}", json={"status": _status("verified")})
                if not pr.is_error:
                    verified += 1
                    await c.post(
                        f"/items/{iid}/comments",
                        json={"comment": f"[nventory] Shelf audit verified in place at '{fp}' by {actor}."},
                    )
            if flag_missing:
                for iid in missing_ids:
                    pr = await c.patch(f"/items/{iid}", json={"status": _status("discrepancy")})
                    if not pr.is_error:
                        flagged += 1
                        await c.post(
                            f"/items/{iid}/comments",
                            json={"comment": f"[nventory] Shelf audit: missing from '{fp}' during check by {actor}."},
                        )
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)

    await get_inventory_snapshot(force_refresh=True)
    return JSONResponse(
        {
            "ok": True,
            "storage_id": storage_id,
            "storage_short": short_loc,
            "verified_count": verified,
            "flagged_missing_count": flagged,
            "unexpected_count": len(unexpected_ids),
            "persisted": "elabftw",
        }
    )


async def api_tag_svg(request: Request):
    try:
        tag_id = int(request.path_params["tag_id"])
        svg = render_tag36h11_svg(tag_id)
    except ValueError as e:
        return JSONResponse({"detail": str(e)}, status_code=400)
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "private, max-age=3600"})


# ---------------------------------------------------------------------------
# Media Prep workflow (Solutions cat=2, Vessels cat=16, Batches cat=4, Experiments)
# ---------------------------------------------------------------------------


def parse_recipe_xlsx(xlsx_bytes: bytes) -> dict[str, Any]:
    """Parse an eLabFTW recipe.xlsx workbook (B1=Target Volume mL, rows 4..N=ingredients)."""
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), data_only=False)
    ws = wb.active
    raw_vol = ws["B1"].value
    try:
        target_vol_ml = float(raw_vol) if raw_vol is not None else 1000.0
    except (TypeError, ValueError):
        target_vol_ml = 1000.0
    rows: list[dict[str, Any]] = []
    for r_idx in range(4, ws.max_row + 1):
        comp = ws.cell(r_idx, 1).value
        src = ws.cell(r_idx, 2).value
        per_l = ws.cell(r_idx, 3).value
        unit = ws.cell(r_idx, 5).value
        notes = ws.cell(r_idx, 6).value
        if comp is None and src is None:
            continue
        try:
            per_l_num = float(per_l) if per_l is not None else 0.0
        except (TypeError, ValueError):
            per_l_num = 0.0
        rows.append(
            {
                "row": r_idx,
                "component": str(comp or "").strip(),
                "source_id": str(src or "").strip(),
                "per_l": per_l_num,
                "unit": str(unit or "").strip(),
                "notes": str(notes or "").strip(),
            }
        )
    return {"target_volume_ml": target_vol_ml, "ingredients": rows}


def scale_recipe_xlsx(xlsx_bytes: bytes, new_volume_ml: float) -> bytes:
    """Return a copy of recipe.xlsx with B1 updated to new_volume_ml."""
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes))
    ws = wb.active
    ws["B1"].value = round(float(new_volume_ml), 4)
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def _resolve_stock_bottles_for_source(snap: dict[str, Any], source_id: str) -> tuple[str, int | None, list[dict[str, Any]]]:
    """Resolve an ingredient source_id ('item:<id>' or 'compound:<id>') to active physical bottles in stock."""
    if not source_id or ":" not in source_id:
        return "unknown", None, []
    prefix, raw_id = source_id.split(":", 1)
    if prefix != "item" or not raw_id.strip().isdigit():
        return prefix, None, []
    src_iid = int(raw_id.strip())
    sol_ids = {int(s["id"]) for s in snap.get("solutions", [])}
    src_kind = "solution" if src_iid in sol_ids else "vendor_item"

    matches: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    batch_or_chem_cats = {cid for cid in (_cat("batch"), _cat("chemical")) if cid is not None} or {4, 9}
    for rec in snap.get("by_item_id", {}).values():
        if rec.get("retired"):
            continue
        if int(rec.get("category") or 0) not in batch_or_chem_cats:
            continue
        if int(rec.get("governing_id") or 0) == src_iid:
            iid = int(rec["item_id"])
            if iid in seen_ids:
                continue
            seen_ids.add(iid)
            cstate = str(rec.get("container_state") or "").strip()
            cstate_l = cstate.lower()
            opened_date = str(rec.get("opened_date") or "").strip()
            is_unopened = "unopened" in cstate_l
            is_opened = (not is_unopened) and (
                bool(opened_date)
                or "out on bench" in cstate_l
                or "open" in cstate_l
                or "in use" in cstate_l
            )
            matches.append(
                {
                    "item_id": iid,
                    "code": rec.get("code") or f"BCH-{iid}",
                    "title": rec.get("title") or "",
                    "tag_id": rec.get("tag_id"),
                    "vessel_item_id": rec.get("vessel_item_id"),
                    "storage_short": rec.get("current_storage_short") or "",
                    "storage_tag_id": rec.get("current_storage_tag_id"),
                    "lot_number": rec.get("lot_number") or "",
                    "quantity": rec.get("quantity") or "",
                    "expiry": rec.get("expiry") or "",
                    "opened_date": opened_date,
                    "is_opened": is_opened,
                    "container_state": cstate,
                    "elab_url": rec.get("elab_url") or _elab_item_url(iid),
                }
            )

    def _bottle_sort_key(m: dict[str, Any]) -> tuple:
        cstate_l = (m.get("container_state") or "").lower()
        if m.get("is_opened"):
            open_rank = 0
        elif "unopened" in cstate_l:
            open_rank = 2
        else:
            open_rank = 1
        exp = str(m.get("expiry") or "").strip()
        exp_key = (0, exp) if exp else (1, "9999-99-99")
        return (open_rank, exp_key, m["tag_id"] is None, int(m["tag_id"] or 9999), m["item_id"])

    matches.sort(key=_bottle_sort_key)
    return src_kind, src_iid, matches


async def _find_prep_template_for_solution(c: httpx.AsyncClient, solution_title: str) -> dict[str, Any] | None:
    """Find the paired Solution Prep template (cat=5) matching a Solution (cat=2) title."""
    r = await c.get("/experiments_templates?limit=500")
    if r.status_code != 200 or not isinstance(r.json(), list):
        return None
    target_lower = f"solution prep: {solution_title}".strip().lower()
    for t in r.json():
        if int(t.get("state") or 1) != 1:
            continue
        title = str(t.get("title") or "").strip().lower()
        if title == target_lower:
            td = await c.get(f"/experiments_templates/{int(t['id'])}")
            if td.status_code == 200:
                return td.json()
    return None


async def api_media_recipes(request: Request):
    """List all active Solutions (cat=2) and Reusable Vessels (cat=16) for the Media Prep tab."""
    force = request.query_params.get("refresh") == "1"
    snap = await get_inventory_snapshot(force_refresh=force)
    active_batches_by_sol: dict[int, list[dict[str, Any]]] = {}
    for rec in snap.get("by_item_id", {}).values():
        if rec.get("retired") or int(rec.get("category") or 0) != 4:
            continue
        gid = int(rec.get("governing_id") or 0)
        if gid:
            active_batches_by_sol.setdefault(gid, []).append(
                {
                    "item_id": int(rec["item_id"]),
                    "code": rec.get("code"),
                    "title": rec.get("title"),
                    "tag_id": rec.get("tag_id"),
                    "vessel_item_id": rec.get("vessel_item_id"),
                    "quantity": rec.get("quantity"),
                    "expiry": rec.get("expiry"),
                    "storage_short": rec.get("current_storage_short"),
                }
            )

    recipes_out = []
    for s in snap.get("solutions", []):
        sid = int(s["id"])
        recipes_out.append(
            {
                "id": sid,
                "title": s["title"],
                "storage_temp": s["storage_temp"],
                "sterilisation_method": s["sterilisation_method"],
                "ghs_signal": s["ghs_signal"],
                "h_statements": s["h_statements"],
                "class_label": s["class_label"],
                "default_storage_id": s["default_storage_id"],
                "default_storage_short": s["default_storage_short"],
                "allowed_storage_ids": s["allowed_storage_ids"],
                "elab_url": s["elab_url"],
                "active_batches": active_batches_by_sol.get(sid, []),
            }
        )

    return JSONResponse(
        {
            "ok": True,
            "solutions": recipes_out,
            "vessels": snap.get("vessels", []),
            "next_vessel_tag_id": snap.get("next_vessel_tag_id"),
            "next_vessel_number": snap.get("next_vessel_number"),
            "locations": snap.get("locations", []),
            "live_source": snap["live_source"],
            "printer_configured": printer_configured(),
        }
    )


def _add_days_iso(days: int) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(time.time() + int(days) * 86400))


async def _fetch_open_pr_by_entity(c: httpx.AsyncClient | None) -> dict[int, dict[str, Any]]:
    """Return a map of vendor_item_id -> latest open procurement request."""
    if c is None:
        return {}
    try:
        r = await c.get(f"/teams/{_team_id()}/procurement_requests?limit=500")
        if r.status_code != 200 or not isinstance(r.json(), list):
            return {}
    except Exception:  # noqa: BLE001
        return {}
    by_eid: dict[int, dict[str, Any]] = {}
    for p in r.json():
        st_h = str(p.get("state_human") or "").lower()
        st_code = int(p.get("state") or 0)
        if st_code in (40, 60) or st_h in ("received", "completed", "cancelled", "rejected", "denied"):
            continue
        eid = p.get("entity_id")
        if eid is None or not str(eid).isdigit():
            continue
        eid_i = int(eid)
        created = str(p.get("created_at") or "")[:10]
        # Prefer PO date mentioned in body if present, else created_at
        body_txt = str(p.get("body") or "")
        m_date = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", body_txt)
        ordered_date = m_date.group(1) if m_date else created
        pr_info = {
            "id": int(p["id"]),
            "state": st_code,
            "state_human": str(p.get("state_human") or "Pending"),
            "ordered_date": ordered_date,
            "created_at": created,
            "qty_ordered": int(p.get("qty_ordered") or 1),
            "qty_received": int(p.get("qty_received") or 0),
            "body": body_txt[:160],
        }
        prev = by_eid.get(eid_i)
        if prev is None or pr_info["id"] > prev["id"]:
            by_eid[eid_i] = pr_info
    return by_eid


async def _resolve_missing_sub_ingredients(
    c: httpx.AsyncClient | None,
    snap: dict[str, Any],
    solution_id: int,
    solution_title: str,
    needed_vol_ml: float,
    visited: set[int],
    recipe_cache: dict[int, dict[str, Any]],
    open_prs: dict[int, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Recursively check which raw ingredients are missing in order to prepare a child solution."""
    if solution_id in visited or len(visited) >= 6 or c is None:
        return []
    visited = visited | {solution_id}
    open_prs = open_prs or {}

    parsed = recipe_cache.get(solution_id)
    if parsed is None:
        sr = await c.get(f"/items/{solution_id}")
        if sr.status_code != 200:
            return []
        sd = sr.json()
        rx = next((u for u in (sd.get("uploads") or []) if u.get("real_name") == "recipe.xlsx"), None)
        if rx is None:
            return []
        ur = await c.get(f"/items/{solution_id}/uploads/{int(rx['id'])}?format=binary")
        if ur.status_code != 200 or not ur.content:
            return []
        parsed = parse_recipe_xlsx(ur.content)
        recipe_cache[solution_id] = parsed

    sf = (needed_vol_ml / 1000.0) if needed_vol_ml > 0 else (float(parsed.get("target_volume_ml") or 1000.0) / 1000.0)
    missing: list[dict[str, Any]] = []
    for sub in parsed.get("ingredients", []):
        sub_kind, sub_iid, sub_bottles = _resolve_stock_bottles_for_source(snap, sub["source_id"])
        sub_amt = round(float(sub["per_l"]) * sf, 4)
        if sub_bottles:
            continue
        if sub_kind == "solution" and sub_iid is not None:
            sub_vol = sub_amt if re.match(r"^ml$", sub["unit"].strip(), re.I) and sub_amt > 0 else 1000.0
            nested = await _resolve_missing_sub_ingredients(
                c, snap, sub_iid, sub["component"], sub_vol, visited, recipe_cache, open_prs
            )
            if nested:
                missing.extend(nested)
            else:
                missing.append(
                    {
                        "component": sub["component"],
                        "source_id": sub["source_id"],
                        "source_item_id": sub_iid,
                        "parent_solution": solution_title,
                        "needed_amount": sub_amt,
                        "unit": sub["unit"],
                        "open_pr": open_prs.get(sub_iid) if sub_iid else None,
                    }
                )
        else:
            missing.append(
                {
                    "component": sub["component"],
                    "source_id": sub["source_id"],
                    "source_item_id": sub_iid,
                    "parent_solution": solution_title,
                    "needed_amount": sub_amt,
                    "unit": sub["unit"],
                    "open_pr": open_prs.get(sub_iid) if sub_iid else None,
                }
            )
    return missing


async def api_media_recipe_detail(request: Request):
    """Fetch a Solution's recipe.xlsx scaled to volume_ml, resolve stock bottles, and load prep template steps."""
    solution_id = int(request.path_params["solution_id"])
    vol_param = request.query_params.get("volume_ml")
    req_vol_ml: float | None = None
    if vol_param is not None and str(vol_param).strip() != "":
        try:
            req_vol_ml = float(vol_param)
            if req_vol_ml <= 0 or req_vol_ml > 100000:
                return JSONResponse({"detail": "volume_ml must be between 0 and 100000."}, status_code=400)
        except ValueError:
            return JSONResponse({"detail": "volume_ml must be a number."}, status_code=400)

    snap = await get_inventory_snapshot()
    sol_entry = next((s for s in snap.get("solutions", []) if int(s["id"]) == solution_id), None)
    if sol_entry is None and not ELAB_API_KEY:
        return JSONResponse({"detail": f"Solution #{solution_id} not found."}, status_code=404)

    recipe_parsed: dict[str, Any] = {"target_volume_ml": req_vol_ml or 1000.0, "ingredients": []}
    prep_template: dict[str, Any] | None = None
    sol_title = sol_entry["title"] if sol_entry else f"Solution #{solution_id}"
    sol_profile = sol_entry["profile"] if sol_entry else None
    sterilisation = sol_entry.get("sterilisation_method", "") if sol_entry else ""
    shelf_life_days = sol_entry.get("shelf_life_days") if sol_entry else None
    shelf_life_source = sol_entry.get("shelf_life_source", "") if sol_entry else ""
    sub_missing_by_row: dict[int, list[dict[str, Any]]] = {}
    open_prs: dict[int, dict[str, Any]] = {}

    if ELAB_API_KEY:
        try:
            async with _elab_client() as c:
                open_prs = await _fetch_open_pr_by_entity(c)
                sr = await c.get(f"/items/{solution_id}")
                if sr.status_code != 200:
                    return JSONResponse({"detail": f"Solution #{solution_id} not found in eLabFTW."}, status_code=404)
                sd = sr.json()
                sol_title = str(sd.get("title") or sol_title).strip()
                ef = (sd.get("metadata_decoded") or {}).get("extra_fields") or json.loads(sd.get("metadata") or "{}").get("extra_fields", {})
                if not sterilisation:
                    sterilisation = str(ef.get("Sterilisation method", {}).get("value") or "").strip()
                if shelf_life_days is None:
                    raw_shelf = str(ef.get("shelf_life_days", {}).get("value") or "").strip()
                    if re.match(r"^\d+(\.\d+)?$", raw_shelf):
                        shelf_life_days = int(float(raw_shelf))
                if not shelf_life_source:
                    shelf_life_source = str(ef.get("shelf_life_source", {}).get("value") or "").strip()
                if sol_profile is None:
                    sol_profile = classify_governing_profile(sol_title, 2, sol_title, ef)

                rx = next((u for u in (sd.get("uploads") or []) if u.get("real_name") == "recipe.xlsx"), None)
                if rx is not None:
                    ur = await c.get(f"/items/{solution_id}/uploads/{int(rx['id'])}?format=binary")
                    if ur.status_code == 200 and ur.content:
                        recipe_parsed = parse_recipe_xlsx(ur.content)

                # Propagate missing raw stock through any out-of-stock child solution ingredients
                default_vol_ml_tmp = float(recipe_parsed.get("target_volume_ml") or 1000.0)
                eff_vol_ml = req_vol_ml if req_vol_ml is not None else default_vol_ml_tmp
                eff_sf = eff_vol_ml / 1000.0
                recipe_cache: dict[int, dict[str, Any]] = {solution_id: recipe_parsed}
                for ing in recipe_parsed.get("ingredients", []):
                    sk, siid, sbottles = _resolve_stock_bottles_for_source(snap, ing["source_id"])
                    if sk == "solution" and siid is not None and not sbottles:
                        needed_sub_vol = round(float(ing["per_l"]) * eff_sf, 4)
                        if not re.match(r"^ml$", ing["unit"].strip(), re.I) or needed_sub_vol <= 0:
                            needed_sub_vol = 1000.0
                        sub_missing_by_row[ing["row"]] = await _resolve_missing_sub_ingredients(
                            c, snap, siid, ing["component"], needed_sub_vol, {solution_id}, recipe_cache, open_prs
                        )

                td = await _find_prep_template_for_solution(c, sol_title)
                if td is not None:
                    tef = (td.get("metadata_decoded") or {}).get("extra_fields") or json.loads(td.get("metadata") or "{}").get("extra_fields", {})
                    steps_raw = sorted(td.get("steps") or [], key=lambda st: (int(st.get("ordering") or 0), int(st.get("id") or 0)))
                    prep_template = {
                        "id": int(td["id"]),
                        "title": str(td.get("title") or ""),
                        "containment_controls": tef.get("containment_controls", {}).get("value") or [],
                        "process_factors": tef.get("process_factors", {}).get("value") or [],
                        "steps": [
                            {
                                "id": int(st["id"]),
                                "ordering": idx + 1,
                                "body": re.sub(r"<[^>]+>", " ", str(st.get("body") or "")).strip(),
                            }
                            for idx, st in enumerate(steps_raw)
                        ],
                    }
        except (ElabError, httpx.HTTPError) as e:
            return JSONResponse({"detail": str(e)}, status_code=502)

    default_vol_ml = float(recipe_parsed.get("target_volume_ml") or 1000.0)
    target_vol_ml = req_vol_ml if req_vol_ml is not None else default_vol_ml
    scale_factor = target_vol_ml / 1000.0

    ingredients_out = []
    missing_transitive: list[dict[str, Any]] = []
    for ing in recipe_parsed.get("ingredients", []):
        src_kind, src_iid, stock_bottles = _resolve_stock_bottles_for_source(snap, ing["source_id"])
        scaled_amt = round(float(ing["per_l"]) * scale_factor, 4)
        missing_sub = sub_missing_by_row.get(ing["row"], [])
        ing_open_pr = open_prs.get(src_iid) if (src_kind == "vendor_item" and src_iid is not None) else None
        if not stock_bottles:
            if src_kind == "solution" and missing_sub:
                missing_transitive.extend(missing_sub)
            elif src_kind != "solution":
                missing_transitive.append(
                    {
                        "component": ing["component"],
                        "source_id": ing["source_id"],
                        "source_item_id": src_iid,
                        "parent_solution": sol_title,
                        "needed_amount": scaled_amt,
                        "unit": ing["unit"],
                        "open_pr": ing_open_pr,
                    }
                )
        ingredients_out.append(
            {
                "row": ing["row"],
                "component": ing["component"],
                "source_id": ing["source_id"],
                "source_kind": src_kind,
                "source_item_id": src_iid,
                "per_l": ing["per_l"],
                "target_amount": scaled_amt,
                "unit": ing["unit"],
                "notes": ing["notes"],
                "in_stock": len(stock_bottles) > 0,
                "stock_bottles": stock_bottles,
                "open_pr": ing_open_pr,
                "missing_sub_ingredients": missing_sub,
                "can_make_from_stock": len(missing_sub) == 0,
            }
        )

    default_expiry = _add_days_iso(shelf_life_days) if shelf_life_days is not None else ""
    return JSONResponse(
        {
            "ok": True,
            "solution": {
                "id": solution_id,
                "title": sol_title,
                "storage_temp": sol_profile["req_temp"] if sol_profile else "RT",
                "sterilisation_method": sterilisation,
                "shelf_life_days": shelf_life_days,
                "shelf_life_source": shelf_life_source,
                "default_expiry": default_expiry,
                "ghs_signal": sol_profile["ghs_signal"] if sol_profile else "None",
                "h_statements": sol_profile["h_statements"] if sol_profile else [],
                "ghs_words": sol_profile["ghs_words"] if sol_profile else [],
                "class_label": sol_profile["class_label"] if sol_profile else "",
                "default_storage_id": sol_profile["default_storage_id"] if sol_profile else 48,
                "default_storage_short": sol_profile["default_storage_short"] if sol_profile else "",
                "allowed_storage_ids": sol_profile["allowed_storage_ids"] if sol_profile else [],
                "elab_url": _elab_item_url(solution_id),
            },
            "default_volume_ml": default_vol_ml,
            "target_volume_ml": target_vol_ml,
            "scale_factor": round(scale_factor, 6),
            "ingredients": ingredients_out,
            "missing_transitive_ingredients": missing_transitive,
            "prep_template": prep_template,
        }
    )


async def api_media_vessel_register(request: Request):
    """Register a new reusable lab vessel (cat=16, VES-NNN) with a permanent AprilTag (#100..#299)."""
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)

    vessel_type = str(body.get("vessel_type") or "GL45 borosilicate bottle").strip()
    raw_cap = body.get("nominal_capacity_ml")
    try:
        cap_ml = float(raw_cap) if raw_cap is not None and str(raw_cap).strip() != "" else 1000.0
        if cap_ml <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return JSONResponse({"detail": "nominal_capacity_ml must be a positive number."}, status_code=400)

    tare_str = str(body.get("tare_weight_g") or "").strip()
    if tare_str:
        try:
            float(tare_str)
        except ValueError:
            return JSONResponse({"detail": "tare_weight_g must be a number."}, status_code=400)

    snap = await get_inventory_snapshot()
    raw_tag = body.get("apriltag_id")
    if raw_tag is not None and str(raw_tag).strip() != "":
        try:
            tag_id = int(raw_tag)
        except (TypeError, ValueError):
            return JSONResponse({"detail": "apriltag_id must be an integer."}, status_code=400)
    else:
        tag_id = snap.get("next_vessel_tag_id")
        if tag_id is None:
            return JSONResponse({"detail": "No free vessel AprilTag IDs left in pool 100..299."}, status_code=400)

    if not (POOL_VESSEL[0] <= tag_id <= POOL_VESSEL[1]):
        return JSONResponse(
            {"detail": f"Vessel AprilTag must be in pool {POOL_VESSEL[0]}..{POOL_VESSEL[1]}."},
            status_code=400,
        )
    existing_tag = snap["tags"].get(str(tag_id))
    if existing_tag and not existing_tag.get("retired"):
        return JSONResponse(
            {"detail": f"AprilTag #{tag_id:03d} is already assigned to {existing_tag.get('code')} ({existing_tag.get('title')})."},
            status_code=400,
        )

    storage_id = int(body.get("storage_id") or 48)
    unit = STORAGE_BY_ID.get(storage_id) or STORAGE_BY_ID[48]
    full_path = str(unit["full_path"])
    next_num = int(snap.get("next_vessel_number") or 1)
    ves_code = f"VES-{next_num:03d}"
    cap_display = f"{int(cap_ml)} mL" if cap_ml.is_integer() else f"{cap_ml:g} mL"
    title = f"{ves_code} — {vessel_type} ({cap_display})"
    actor = _email(request)

    if not ELAB_API_KEY:
        new_id = max((int(k) for k in snap["by_item_id"] if str(k).isdigit()), default=2000) + 1
        rec = {
            "tag_id": tag_id,
            "pool": "vessel",
            "item_id": new_id,
            "category": _cat("vessel") or 16,
            "code": ves_code,
            "vessel_code": ves_code,
            "title": title,
            "substance_name": "Empty Vessel (Clean / available)",
            "quantity": cap_display,
            "tare_weight_g": tare_str,
            "container_state": "Clean / available",
            "status_id": _status("verified"),
            "retired": False,
            "current_storage_id": int(unit["id"]),
            "current_storage_path": full_path,
            "current_storage_short": short_location_name(full_path),
            "current_storage_tag_id": unit.get("apriltag_id"),
            "home_valid": True,
            "home_errors": [],
            "elab_url": _elab_item_url(new_id),
            "profile": {"ghs_signal": "None", "h_statements": [], "req_temp": "RT"},
        }
        snap["by_item_id"][str(new_id)] = rec
        snap["tags"][str(tag_id)] = rec
        snap["items"].append(rec)
        snap.setdefault("vessels", []).append(
            {
                "item_id": new_id,
                "code": ves_code,
                "title": title,
                "tag_id": tag_id,
                "vessel_type": vessel_type,
                "nominal_capacity": cap_display,
                "nominal_capacity_ml": cap_ml,
                "tare_weight_g": tare_str,
                "vessel_state": "Clean / available",
                "storage_short": short_location_name(full_path),
                "active_batch_id": None,
                "active_batch_code": None,
                "active_batch_title": None,
                "active_batch_expiry": None,
                "elab_url": rec["elab_url"],
            }
        )
        snap["next_vessel_number"] = next_num + 1
        return JSONResponse(
            {
                "ok": True,
                "item_id": new_id,
                "code": ves_code,
                "title": title,
                "apriltag_id": tag_id,
                "nominal_capacity": cap_display,
                "tare_weight_g": tare_str,
                "elab_url": rec["elab_url"],
                "persisted": "memory",
            }
        )

    try:
        async with _elab_client() as c:
            cr = await c.post("/items", json={"template": _tpl("vessel")})
            if cr.status_code not in (200, 201):
                raise ElabError(f"POST /items failed ({cr.status_code}): {cr.text[:200]}")
            loc_hdr = cr.headers.get("location") or cr.headers.get("Location") or ""
            if loc_hdr:
                new_id = int(loc_hdr.rstrip("/").split("/")[-1])
            else:
                new_id = int(cr.json()["id"])

            ef = {
                "vessel_id": {"type": "text", "value": ves_code},
                "vessel_type": {"type": "text", "value": vessel_type},
                "nominal_capacity": {"type": "number", "value": str(int(cap_ml) if cap_ml.is_integer() else cap_ml), "unit": "mL"},
                "tare_weight_g": {"type": "number", "value": tare_str, "unit": "g"},
                "apriltag_id": {"type": "number", "value": str(tag_id)},
                "vessel_state": {"type": "select", "value": "Clean / available", "options": ["Clean / available", "In use (holding batch)", "Dirty / awaiting wash", "In autoclave", "Damaged / retired"]},
                "storage_location": {"type": "text", "value": full_path},
            }
            pr = await c.patch(
                f"/items/{new_id}",
                json={
                    "title": title,
                    "category": _cat("vessel") or 16,
                    "status": _status("verified"),
                    "metadata": json.dumps({"extra_fields": ef}),
                },
            )
            if pr.is_error:
                raise ElabError(f"PATCH /items/{new_id} failed ({pr.status_code}): {pr.text[:200]}")
            await c.post(
                f"/items/{new_id}/comments",
                json={"comment": f"[nventory] Registered reusable vessel {ves_code} (AprilTag #{tag_id:03d}) by {actor}."},
            )
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)

    await get_inventory_snapshot(force_refresh=True)
    return JSONResponse(
        {
            "ok": True,
            "item_id": new_id,
            "code": ves_code,
            "title": title,
            "apriltag_id": tag_id,
            "nominal_capacity": cap_display,
            "tare_weight_g": tare_str,
            "elab_url": _elab_item_url(new_id),
            "persisted": "elabftw",
        }
    )


async def api_media_vessel_retire_batch(request: Request):
    """Retire the active batch inside a reusable vessel (cat=16) so the bottle can be reused."""
    vessel_id = int(request.path_params["vessel_id"])
    actor = _email(request)
    snap = await get_inventory_snapshot()
    ves = next((v for v in snap.get("vessels", []) if int(v["item_id"]) == vessel_id), None)
    if ves is None:
        return JSONResponse({"detail": f"Vessel #{vessel_id} not found."}, status_code=404)
    old_batch_id = ves.get("active_batch_id")

    if not ELAB_API_KEY:
        if old_batch_id and str(old_batch_id) in snap["by_item_id"]:
            snap["by_item_id"][str(old_batch_id)]["retired"] = True
            snap["by_item_id"][str(old_batch_id)]["container_state"] = "Empty / disposed"
            snap["by_item_id"][str(old_batch_id)]["status_id"] = 4
        ves["vessel_state"] = "Clean / available"
        ves["active_batch_id"] = None
        ves["active_batch_code"] = None
        ves["active_batch_title"] = None
        return JSONResponse({"ok": True, "vessel_id": vessel_id, "retired_batch_id": old_batch_id, "persisted": "memory"})

    try:
        async with _elab_client() as c:
            if old_batch_id is not None:
                br = await c.get(f"/items/{int(old_batch_id)}")
                if br.status_code == 200:
                    bd = br.json()
                    bmeta = bd.get("metadata_decoded") or json.loads(bd.get("metadata") or "{}")
                    bef = bmeta.setdefault("extra_fields", {})
                    bef.setdefault("container_state", {"type": "text"})["value"] = "Empty / disposed"
                    await c.patch(
                        f"/items/{int(old_batch_id)}",
                        json={"status": 4, "metadata": json.dumps(bmeta)},
                    )
                    await c.post(
                        f"/items/{int(old_batch_id)}/comments",
                        json={"comment": f"[nventory] Retired batch so vessel {ves['code']} can be reused (by {actor})."},
                    )
            vr = await c.get(f"/items/{vessel_id}")
            if vr.status_code == 200:
                vd = vr.json()
                vmeta = vd.get("metadata_decoded") or json.loads(vd.get("metadata") or "{}")
                vef = vmeta.setdefault("extra_fields", {})
                vef.setdefault("vessel_state", {"type": "text"})["value"] = "Clean / available"
                await c.patch(f"/items/{vessel_id}", json={"metadata": json.dumps(vmeta)})
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)

    await get_inventory_snapshot(force_refresh=True)
    return JSONResponse({"ok": True, "vessel_id": vessel_id, "retired_batch_id": old_batch_id, "persisted": "elabftw"})


_MEDIA_COMPLETE_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_MEDIA_COMPLETE_INFLIGHT: set[tuple[str, str]] = set()
_MEDIA_COMPLETE_CACHE_TTL_S = 3600.0
_MEDIA_COMPLETE_CACHE_MAX = 256


async def api_media_complete(request: Request):
    """Complete a media preparation: create a Batch (cat=4) + eLabFTW Experiment from Solution Prep template."""
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)

    actor = _email(request)
    idempotency_key = str(body.get("idempotency_key") or "").strip()[:128]
    idem_cache_key = (actor, idempotency_key) if idempotency_key else None
    if idem_cache_key is not None:
        now_ts = time.time()
        cached = _MEDIA_COMPLETE_CACHE.get(idem_cache_key)
        if cached is not None:
            ts, prev_payload = cached
            if now_ts - ts < _MEDIA_COMPLETE_CACHE_TTL_S:
                return JSONResponse({**prev_payload, "deduplicated": True})
            _MEDIA_COMPLETE_CACHE.pop(idem_cache_key, None)
        if idem_cache_key in _MEDIA_COMPLETE_INFLIGHT:
            return JSONResponse(
                {"detail": "Batch creation is already in progress for this submission."},
                status_code=409,
            )
        _MEDIA_COMPLETE_INFLIGHT.add(idem_cache_key)

    try:
        return await _api_media_complete_impl(body, actor, idem_cache_key)
    finally:
        if idem_cache_key is not None:
            _MEDIA_COMPLETE_INFLIGHT.discard(idem_cache_key)


async def _api_media_complete_impl(
    body: dict[str, Any],
    actor: str,
    idem_cache_key: tuple[str, str] | None,
) -> JSONResponse:
    try:
        solution_id = int(body.get("solution_id"))
        volume_ml = float(body.get("volume_ml"))
        if volume_ml <= 0 or volume_ml > 100000:
            raise ValueError
    except (TypeError, ValueError):
        return JSONResponse({"detail": "Valid solution_id and positive volume_ml are required."}, status_code=400)

    vessel_id_raw = body.get("vessel_id")
    vessel_id: int | None = None
    if vessel_id_raw is not None and str(vessel_id_raw).strip() != "":
        try:
            vessel_id = int(vessel_id_raw)
        except (TypeError, ValueError):
            return JSONResponse({"detail": "vessel_id must be an integer."}, status_code=400)

    storage_id_raw = body.get("storage_id")
    try:
        storage_id = int(storage_id_raw)
    except (TypeError, ValueError):
        return JSONResponse({"detail": "Valid storage_id is required."}, status_code=400)
    unit = STORAGE_BY_ID.get(storage_id)
    if unit is None:
        return JSONResponse({"detail": f"Unknown storage_id {storage_id}."}, status_code=400)

    expiry = str(body.get("expiry") or "").strip()
    notes = str(body.get("notes") or "").strip()
    photo_data_url = str(body.get("photo_data_url") or "").strip()
    ingredients_in = body.get("ingredients") if isinstance(body.get("ingredients"), list) else []
    steps_in = body.get("steps_completed") if isinstance(body.get("steps_completed"), list) else []
    who_name = display_name(actor)
    today_iso = time.strftime("%Y-%m-%d")

    snap = await get_inventory_snapshot()
    sol_entry = next((s for s in snap.get("solutions", []) if int(s["id"]) == solution_id), None)
    if sol_entry is None:
        return JSONResponse({"detail": f"Solution #{solution_id} not found."}, status_code=404)

    sol_title = str(sol_entry["title"])
    profile = sol_entry["profile"]
    # Auto-calculate expiry if omitted and shelf_life_days is configured (capped by used lots' earliest expiry)
    if not expiry and sol_entry.get("shelf_life_days") is not None:
        calc_exp = _add_days_iso(int(sol_entry["shelf_life_days"]))
        lot_exps = []
        for ing in ingredients_in:
            ubid = ing.get("used_batch_id")
            if ubid is not None and str(ubid).isdigit():
                brec = snap["by_item_id"].get(str(int(ubid)))
                bexp = str((brec or {}).get("expiry") or "").strip()
                if re.match(r"^\d{4}-\d{2}-\d{2}$", bexp):
                    lot_exps.append(bexp)
        expiry = min([calc_exp] + lot_exps) if lot_exps else calc_exp
    ok_storage, storage_errors = validate_storage_assignment(profile, unit, sol_title)
    if not ok_storage:
        return JSONResponse(
            {"detail": "COSHH / Storage safety check blocked batch creation: " + " ".join(storage_errors)},
            status_code=400,
        )

    vessel_entry = next((v for v in snap.get("vessels", []) if int(v["item_id"]) == vessel_id), None) if vessel_id else None
    if vessel_id is not None and vessel_entry is None:
        return JSONResponse({"detail": f"Vessel #{vessel_id} not found."}, status_code=404)
    if vessel_entry and vessel_entry.get("active_batch_id") is not None:
        return JSONResponse(
            {
                "detail": f"Vessel {vessel_entry['code']} still holds active batch {vessel_entry.get('active_batch_code')}. Retire the old batch first."
            },
            status_code=400,
        )

    vol_str = str(int(volume_ml)) if volume_ml.is_integer() else f"{volume_ml:g}"
    qty_display = f"{vol_str} mL"
    full_path = str(unit["full_path"])
    short_loc = short_location_name(full_path)
    next_num = int(snap.get("next_batch_number") or 1)
    batch_code = f"BCH-{next_num:03d}"
    batch_title = f"{batch_code} — {sol_title} ({qty_display})"
    exp_title = f"{today_iso} Media Prep: {sol_title} ({qty_display}) [{batch_code}]"

    # Decode optional bottle photo
    photo_payload: tuple[str, bytes, str] | None = None
    if photo_data_url.startswith("data:image/"):
        try:
            hdr, b64 = photo_data_url.split(",", 1)
            mime = hdr.split(";")[0].split(":", 1)[1] or "image/jpeg"
            photo_payload = ("prep_photo.jpg", base64.b64decode(b64), mime)
        except Exception as e:  # noqa: BLE001
            logger.warning("Failed decoding media prep photo: %s", e)

    # Build HTML summary body for the eLabFTW Experiment
    ves_line = (
        f"{html.escape(vessel_entry['code'])} (AprilTag #{int(vessel_entry['tag_id']):03d})"
        if vessel_entry and vessel_entry.get("tag_id") is not None
        else (html.escape(vessel_entry["code"]) if vessel_entry else "Unassigned / disposable bottle")
    )
    rows_html = []
    used_batch_ids: list[int] = []
    for ing in ingredients_in:
        comp = html.escape(str(ing.get("component") or ""))
        tgt = f"{ing.get('target_amount', '')} {ing.get('unit', '')}".strip()
        act_raw = ing.get("actual_amount")
        act = f"{act_raw} {ing.get('unit', '')}".strip() if act_raw not in (None, "") else tgt
        lot = html.escape(str(ing.get("used_batch_code") or "—"))
        added_mark = "Yes" if ing.get("added") else "No"
        ubid = ing.get("used_batch_id")
        if ubid is not None and str(ubid).isdigit():
            uid_int = int(ubid)
            if uid_int not in used_batch_ids:
                used_batch_ids.append(uid_int)
        rows_html.append(
            f"<tr><td>{comp}</td><td>{html.escape(tgt)}</td><td>{html.escape(act)}</td><td>{lot}</td><td>{added_mark}</td></tr>"
        )
    exp_body_html = (
        f"<h3>Media Preparation Summary</h3>"
        f"<ul>"
        f"<li><strong>Solution:</strong> {html.escape(sol_title)} (#{solution_id})</li>"
        f"<li><strong>Batch:</strong> {html.escape(batch_code)}</li>"
        f"<li><strong>Target Volume:</strong> {html.escape(qty_display)}</li>"
        f"<li><strong>Vessel:</strong> {ves_line}</li>"
        f"<li><strong>Storage Location:</strong> {html.escape(short_loc)}</li>"
        f"<li><strong>Prepared By:</strong> {html.escape(who_name)} ({html.escape(today_iso)})</li>"
        f"<li><strong>Expiry:</strong> {html.escape(expiry or 'Not set')}</li>"
        + (f"<li><strong>Notes:</strong> {html.escape(notes)}</li>" if notes else "")
        + f"</ul>"
        + (
            "<h3>Ingredients &amp; Lot Traceability</h3>"
            "<table><thead><tr><th>Component</th><th>Target</th><th>Actual</th><th>Lot Used</th><th>Added</th></tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody></table>"
            if rows_html
            else ""
        )
    )

    if not ELAB_API_KEY:
        new_batch_id = max((int(k) for k in snap["by_item_id"] if str(k).isdigit()), default=2000) + 1
        new_exp_id = 9000 + next_num
        rec = {
            "tag_id": vessel_entry["tag_id"] if vessel_entry else None,
            "pool": "batch",
            "item_id": new_batch_id,
            "category": _cat("batch") or 4,
            "code": batch_code,
            "title": batch_title,
            "substance_name": sol_title,
            "quantity": qty_display,
            "lot_number": "",
            "arrived_or_prepared": today_iso,
            "expiry": expiry,
            "container_state": "In cabinet / location",
            "status_id": _status("verified"),
            "retired": False,
            "vessel_item_id": vessel_id,
            "governing_id": solution_id,
            "current_storage_id": storage_id,
            "current_storage_path": full_path,
            "current_storage_short": short_loc,
            "current_storage_tag_id": unit.get("apriltag_id"),
            "home_valid": True,
            "home_errors": [],
            "elab_url": _elab_item_url(new_batch_id),
            "profile": profile,
        }
        snap["by_item_id"][str(new_batch_id)] = rec
        snap["next_batch_number"] = next_num + 1
        if vessel_entry is not None:
            vessel_entry["vessel_state"] = "In use (holding batch)"
            vessel_entry["active_batch_id"] = new_batch_id
            vessel_entry["active_batch_code"] = batch_code
            vessel_entry["active_batch_title"] = batch_title
            vessel_entry["active_batch_expiry"] = expiry
        return JSONResponse(
            {
                "ok": True,
                "batch_id": new_batch_id,
                "batch_code": batch_code,
                "batch_title": batch_title,
                "batch_elab_url": rec["elab_url"],
                "experiment_id": new_exp_id,
                "experiment_title": exp_title,
                "experiment_elab_url": _elab_exp_url(new_exp_id),
                "vessel_id": vessel_id,
                "vessel_code": vessel_entry["code"] if vessel_entry else None,
                "vessel_tag_id": vessel_entry["tag_id"] if vessel_entry else None,
                "storage_short": short_loc,
                "ghs_signal": profile["ghs_signal"],
                "h_statements": profile["h_statements"],
                "photo_uploaded": False,
                "persisted": "memory",
            }
        )

    photo_uploaded = False
    try:
        async with _elab_client() as c:
            # 1. Fetch parent solution to grab its recipe.xlsx and compounds_links
            sr = await c.get(f"/items/{solution_id}")
            sd = sr.json() if sr.status_code == 200 else {}
            scaled_xlsx: bytes | None = None
            rx = next((u for u in (sd.get("uploads") or []) if u.get("real_name") == "recipe.xlsx"), None)
            if rx is not None:
                ur = await c.get(f"/items/{solution_id}/uploads/{int(rx['id'])}?format=binary")
                if ur.status_code == 200 and ur.content:
                    scaled_xlsx = scale_recipe_xlsx(ur.content, volume_ml)
            sol_compound_ids = [
                int(cl["id"])
                for cl in (sd.get("compounds_links") or [])
                if str(cl.get("id") or "").isdigit()
            ] or list(sol_entry.get("compound_ids") or [])

            # 2. Create the new Batch
            cr = await c.post("/items", json={"template": _tpl("batch")})
            if cr.status_code not in (200, 201):
                raise ElabError(f"POST /items (batch) failed ({cr.status_code}): {cr.text[:200]}")
            loc_hdr = cr.headers.get("location") or cr.headers.get("Location") or ""
            new_batch_id = int(loc_hdr.rstrip("/").split("/")[-1]) if loc_hdr else int(cr.json()["id"])

            batch_ef: dict[str, Any] = {
                "Batch ID": {"type": "text", "value": batch_code},
                "Parent resource": {"type": "items", "value": str(solution_id)},
                "Prepared by": {"type": "text", "value": who_name},
                "Date prepared": {"type": "date", "value": today_iso},
                "expiry": {"type": "date", "value": expiry},
                "storage_location": {"type": "text", "value": full_path},
                "container_state": {"type": "text", "value": "In cabinet / location"},
                "initial_net_qty": {"type": "number", "value": vol_str, "unit": "mL"},
                "current_quantity": {"type": "number", "value": vol_str, "unit": "mL"},
                "apriltag_id": {"type": "text", "value": ""},
            }
            if vessel_id is not None:
                batch_ef["vessel"] = {"type": "items", "value": str(vessel_id)}

            pr = await c.patch(
                f"/items/{new_batch_id}",
                json={
                    "title": batch_title,
                    "category": _cat("batch") or 4,
                    "status": _status("verified"),
                    "metadata": json.dumps({"extra_fields": batch_ef}),
                },
            )
            if pr.is_error:
                raise ElabError(f"PATCH /items/{new_batch_id} failed ({pr.status_code}): {pr.text[:200]}")

            # Link batch -> solution, vessel, ingredient lots, compounds
            await c.post(f"/items/{new_batch_id}/items_links/{solution_id}", json={})
            if vessel_id is not None:
                await c.post(f"/items/{new_batch_id}/items_links/{vessel_id}", json={})
            for ubid in used_batch_ids:
                await c.post(f"/items/{new_batch_id}/items_links/{ubid}", json={})
            for cid in sol_compound_ids:
                await c.post(f"/items/{new_batch_id}/compounds_links/{cid}", json={})

            if scaled_xlsx is not None:
                await c.post(
                    f"/items/{new_batch_id}/uploads",
                    files={"file": ("recipe.xlsx", scaled_xlsx, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                )
            if photo_payload is not None:
                up = await c.post(f"/items/{new_batch_id}/uploads", files={"file": photo_payload})
                photo_uploaded = up.status_code in (200, 201)

            # 3. Transition vessel (cat=16) to 'In use (holding batch)'
            if vessel_id is not None:
                vr = await c.get(f"/items/{vessel_id}")
                if vr.status_code == 200:
                    vd = vr.json()
                    vmeta = vd.get("metadata_decoded") or json.loads(vd.get("metadata") or "{}")
                    vef = vmeta.setdefault("extra_fields", {})
                    vef.setdefault("vessel_state", {"type": "text"})["value"] = "In use (holding batch)"
                    vef.setdefault("storage_location", {"type": "text"})["value"] = full_path
                    await c.patch(f"/items/{vessel_id}", json={"metadata": json.dumps(vmeta)})
                    await c.post(f"/items/{vessel_id}/items_links/{new_batch_id}", json={})

            # 4. Create the eLabFTW Experiment from the paired Solution Prep template
            prep_tmpl = await _find_prep_template_for_solution(c, sol_title)
            exp_post_payload = {"template_id": int(prep_tmpl["id"])} if prep_tmpl else {}
            er = await c.post("/experiments", json=exp_post_payload)
            if er.status_code not in (200, 201):
                raise ElabError(f"POST /experiments failed ({er.status_code}): {er.text[:200]}")
            eloc = er.headers.get("location") or er.headers.get("Location") or ""
            new_exp_id = int(eloc.rstrip("/").split("/")[-1]) if eloc else int(er.json()["id"])

            await c.patch(
                f"/experiments/{new_exp_id}",
                json={"title": exp_title, "body": exp_body_html},
            )

            # Mark completed template steps on the new experiment
            done_orderings = {int(s["ordering"]) for s in steps_in if s.get("done") and str(s.get("ordering") or "").isdigit()}
            if done_orderings:
                esr = await c.get(f"/experiments/{new_exp_id}/steps")
                if esr.status_code == 200 and isinstance(esr.json(), list):
                    exp_steps = sorted(esr.json(), key=lambda st: (int(st.get("ordering") or 0), int(st.get("id") or 0)))
                    for idx, st_obj in enumerate(exp_steps, start=1):
                        if idx in done_orderings:
                            await c.patch(f"/experiments/{new_exp_id}/steps/{int(st_obj['id'])}", json={"finished": 1})

            # Link experiment -> new batch, solution, vessel, ingredient lots
            await c.post(f"/experiments/{new_exp_id}/items_links/{new_batch_id}", json={})
            await c.post(f"/experiments/{new_exp_id}/items_links/{solution_id}", json={})
            if vessel_id is not None:
                await c.post(f"/experiments/{new_exp_id}/items_links/{vessel_id}", json={})
            for ubid in used_batch_ids:
                await c.post(f"/experiments/{new_exp_id}/items_links/{ubid}", json={})

            if scaled_xlsx is not None:
                await c.post(
                    f"/experiments/{new_exp_id}/uploads",
                    files={"file": ("recipe.xlsx", scaled_xlsx, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
                )
            if photo_payload is not None:
                await c.post(f"/experiments/{new_exp_id}/uploads", files={"file": photo_payload})

            await c.post(
                f"/items/{new_batch_id}/comments",
                json={"comment": f"[nventory] Prepared {qty_display} of {sol_title} (Exp #{new_exp_id}) by {actor}."},
            )
    except (ElabError, httpx.HTTPError) as e:
        return JSONResponse({"detail": str(e)}, status_code=502)

    await get_inventory_snapshot(force_refresh=True)
    result_payload = {
        "ok": True,
        "batch_id": new_batch_id,
        "batch_code": batch_code,
        "batch_title": batch_title,
        "batch_elab_url": _elab_item_url(new_batch_id),
        "experiment_id": new_exp_id,
        "experiment_title": exp_title,
        "experiment_elab_url": _elab_exp_url(new_exp_id),
        "vessel_id": vessel_id,
        "vessel_code": vessel_entry["code"] if vessel_entry else None,
        "vessel_tag_id": vessel_entry["tag_id"] if vessel_entry else None,
        "storage_short": short_loc,
        "ghs_signal": profile["ghs_signal"],
        "h_statements": profile["h_statements"],
        "photo_uploaded": photo_uploaded,
        "persisted": "elabftw",
    }
    if idem_cache_key is not None:
        if len(_MEDIA_COMPLETE_CACHE) >= _MEDIA_COMPLETE_CACHE_MAX:
            oldest_key = min(_MEDIA_COMPLETE_CACHE, key=lambda k: _MEDIA_COMPLETE_CACHE[k][0])
            _MEDIA_COMPLETE_CACHE.pop(oldest_key, None)
        _MEDIA_COMPLETE_CACHE[idem_cache_key] = (time.time(), result_payload)
    return JSONResponse(result_payload)


routes = [
    Route("/", index),
    Route("/apriltag_detector.js", detector_js),
    Route("/logo.svg", custom_logo),
    Route("/api/me", whoami),
    Route("/api/tag-codes", api_tag_codes),
    Route("/api/bootstrap", bootstrap),
    Route("/api/evaluate-scene", api_evaluate_scene, methods=["POST"]),
    Route("/api/decode-bits", api_decode_bits, methods=["POST"]),
    Route("/api/items/{item_id:int}/action", api_item_action, methods=["POST"]),
    Route("/api/items/{item_id:int}/labels/preview", api_item_labels_preview, methods=["POST"]),
    Route("/api/items/{item_id:int}/labels/print", api_item_labels_print, methods=["POST"]),
    Route("/api/receive/extract", api_receive_extract, methods=["POST"]),
    Route("/api/receive/create-batch", api_receive_create_batch, methods=["POST"]),
    Route("/api/procurement/open", api_procurement_open),
    Route("/api/procurement/{pr_id:int}/receive-consumable", api_procurement_receive_consumable, methods=["POST"]),
    Route("/api/procurement/request", api_procurement_create_request, methods=["POST"]),
    Route("/api/audit/complete", api_audit_complete, methods=["POST"]),
    Route("/api/media/recipes", api_media_recipes),
    Route("/api/media/recipes/{solution_id:int}", api_media_recipe_detail),
    Route("/api/media/vessels/register", api_media_vessel_register, methods=["POST"]),
    Route("/api/media/vessels/{vessel_id:int}/retire-batch", api_media_vessel_retire_batch, methods=["POST"]),
    Route("/api/media/complete", api_media_complete, methods=["POST"]),
    Route("/api/tag/{tag_id:int}.svg", api_tag_svg),
]

if not ARMED and not DEV_EMAIL:
    logger.error("INVENTORY_ACCESS_TEAM_DOMAIN / INVENTORY_ACCESS_AUD unset: refusing every request")

app = AccessGate(Starlette(routes=routes))
