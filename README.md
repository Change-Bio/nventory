# nventory

Mobile AprilTag augmented-reality scanner, label generator, and wet-lab inventory companion for [eLabFTW](https://www.elabftw.net/).

Point a phone camera at any shelf, COSHH containment tub, fridge, or bench to read `tag36h11` AprilTags (`0..586`) on bottles, reusable vessels, equipment, and shelf edges in real time.

eLabFTW is the single source of truth for everything lab-specific.
On sync, the server discovers your team ID, users and initials, resource categories, item templates, status IDs, and `storage_location` shelves directly from the eLabFTW v2 REST API.

## Features

- **Real-time browser AprilTag CV (`static/apriltag_detector.js`):** Client-side `tag36h11` detector using integral-image adaptive thresholding, connected-component quad extraction, projective homography sampling, and 4-rotation Hamming-distance decoding.
- **Spatial location & COSHH/temperature checking:** Anchors each frame using explicit shelf/tub AprilTags, equipment tags, or peer-bottle neighbour consensus, and flags misplaced bottles or incompatible chemical pairs (e.g. acids next to bases, oxidisers next to flammables, cold reagents at ambient temperature).
- **Target search & AR highlight:** Search by tag number, container code, or substance name to dim non-target bottles and highlight the target with a pulsing reticle and haptic feedback.
- **Receiving, shelf audits & media prep:** Intake new bottles (with optional OpenAI/LiteLLM vision label extraction), run live shelf audits with eLabFTW status write-back, and prepare solutions from `recipe.xlsx` attachments with vessel and batch logging.
- **Unified AprilTag & Zebra label generator (`labels.py`):** Pure-Python `tag36h11` SVG/PNG generator, printable SVG tag-sheet generator, and `32 × 12 mm` QR + CLP/GHS + AprilTag label builders for a Zebra thermal label printer gateway.

## AprilTag `tag36h11` pools

The `tag36h11` family provides 587 codes (`0..586`), split into four non-overlapping ranges:

- **Equipment (`#001..#049`):** Benchtop and fermentation assets (`equipment` category).
- **Storage Locations (`#050..#099`):** Shelves, COSHH containment tubs, fridges, freezers, and drip trays (`storage_location` category in eLabFTW).
- **Reusable Vessels (`#100..#299`):** Permanent bottles and carboys (`vessel` category) that automatically resolve to whichever active solution batch (`batch` category) is currently inside them.
- **Single-Use Chemical & Batch Bottles (`#300..#586`):** Commercial chemical containers and prepared batches (`batch` / `chemical` categories).

## Setting up eLabFTW as the single source of truth

Create the `storage_location` category and template in your eLabFTW instance (and optionally import the example shelf layout to get started):

```sh
ELABFTW_URL=https://elab.example.org ELABFTW_API_KEY=... \
  python3 bootstrap_elab.py --import-json examples/storage_locations_policy.example.json
```

Edit shelf names, AprilTag IDs, temperatures, and allowed/forbidden COSHH classes directly in the eLabFTW web UI.
Category and template IDs for `solutions`, `batch`, `chemical`, `vendor item`, `equipment`, `vessel`, and `storage_location` are discovered automatically by name (and can be overridden with `INVENTORY_CAT_*` / `INVENTORY_TPL_*` environment variables if your instance uses different names).

## Standalone AprilTag CLI (`labels.py`)

`labels.py` works offline with no eLabFTW or external dependencies:

```sh
# Single AprilTag SVG or PNG
python3 labels.py tag 50 --out tag_050.svg
python3 labels.py tag 50 --png tag_050.png --px 256

# Printable SVG grid of shelf tags (#050..#083)
python3 labels.py sheet 50 83 --cols 6 --out shelf_tags.svg

# 32 x 12 mm Zebra label design JSON
python3 labels.py zebra-tag 50
```

## Running locally

```sh
uv run --with-requirements requirements.txt test_app.py
INVENTORY_DEV_EMAIL=lab@example.org \
  INVENTORY_ELAB_URL=https://elab.example.org \
  INVENTORY_ELAB_API_KEY=... \
  uv run --with-requirements requirements.txt uvicorn app:app --port 8766
```

Without `INVENTORY_ELAB_API_KEY`, the app starts in offline demo mode using `examples/storage_locations_policy.example.json`.

## Security model

nventory is designed for a single user, or for people who would each be trusted with the eLabFTW API key it runs under.
The server acts in eLabFTW with that one key, so anyone who can use the app can do anything in eLabFTW that the key's owner can, including creating, editing and archiving items.
Use a key belonging to an account whose eLabFTW permissions you are content to give to everyone who can reach the app.

There are two ways to control who reaches it.

- **Cloudflare Access** (`INVENTORY_ACCESS_TEAM_DOMAIN` and `INVENTORY_ACCESS_AUD`).
  Every request must carry a valid Access assertion, and the email in it is recorded as the actor in eLabFTW comments.
  Access decides who gets in, but everyone it lets in still acts with the same eLabFTW key.
- **`INVENTORY_DEV_EMAIL`**, with no authentication at all.
  The app accepts every request and records that email as the actor, and a client can claim to be anyone by sending an `X-Dev-Email` header, so the actor recorded in eLabFTW cannot be trusted in this mode.
  Only use it on `localhost` or a network where everyone who can reach the port is someone you would hand the API key to.

With neither set, the app refuses every request except `GET /livez`.

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `INVENTORY_ELAB_URL` / `ELABFTW_URL` | *(unset)* | Base URL of your eLabFTW instance (e.g. `https://elab.example.org`). |
| `INVENTORY_ELAB_API_KEY` / `ELABFTW_API_KEY` | *(unset)* | eLabFTW v2 API key. |
| `INVENTORY_ELAB_TEAM_ID` | *(auto)* | Optional override for eLabFTW team ID (discovered from `/users/me`). |
| `INVENTORY_ACCESS_TEAM_DOMAIN` | *(unset)* | Cloudflare Access team domain (e.g. `https://your-team.cloudflareaccess.com`). |
| `INVENTORY_ACCESS_AUD` | *(unset)* | Cloudflare Access application AUD tag. |
| `INVENTORY_DEV_EMAIL` | *(unset)* | Local-only dev bypass email (ignored when `K_SERVICE` is set). |
| `INVENTORY_APP_TITLE` | `nventory` | Title shown in the header and browser tab. |
| `INVENTORY_LOGO_PATH` | *(unset)* | Optional path to a custom SVG/PNG logo served at `/logo.svg`. |
| `INVENTORY_EQUIPMENT_PREFIX` | `EQ` | Default prefix for equipment asset codes. |
| `INVENTORY_PO_REGEX` | `\b([A-Za-z]{2,10}-PO\d{3,6}\|PO[-#]?\d{3,6})\b` | Regex used to group procurement requests by PO reference. |
| `INVENTORY_STORAGE_POLICY_PATH` | *(unset)* | Optional fallback JSON policy path when not using eLabFTW `storage_location` items. |
| `INVENTORY_PRINTER_URL` | *(unset)* | Optional Zebra label printer gateway URL, such as [zebra-label-printer](https://gitlab.nfin.bio/pub/pioreactor/zebra-label-printer). |
| `INVENTORY_PRINTER_NO_AUTH` | `0` | Set to `1` if your printer gateway is on a trusted LAN without Cloudflare Access. |
| `INVENTORY_PRINTER_CF_CLIENT_ID` / `INVENTORY_PRINTER_CF_CLIENT_SECRET` | *(unset)* | Cloudflare Access service token for a printer gateway behind Access. |
| `INVENTORY_LITELLM_URL` / `INVENTORY_LITELLM_API_KEY` | *(unset)* | Optional OpenAI-compatible vision endpoint (OpenAI, LiteLLM, Ollama and similar) for bottle-label photo extraction. The key is sent as `Authorization: Bearer`. |
| `INVENTORY_LITELLM_MODEL` | `gpt-4o-mini` | Vision model name passed to the endpoint. |
| `INVENTORY_LITELLM_REASONING_EFFORT` | *(unset)* | Optional `reasoning_effort` for models that accept it. |
| `INVENTORY_LITELLM_MAX_TOKENS` | `4096` | Response token limit for extraction. |
| `INVENTORY_LITELLM_ID_TOKEN` | *(unset)* | Only for a LiteLLM proxy behind Cloud Run IAM. When an ID token is in use (this value, or one fetched automatically when the app runs on Cloud Run and the endpoint is a `*.run.app` URL), it goes in `Authorization` and the API key moves to LiteLLM's `X-Litellm-Key` header. |
| `INVENTORY_ARCHIVE_DIR` | *(unset)* | Directory to keep each label-extraction photo and its result JSON in, for audit and debugging. |
| `INVENTORY_ARCHIVE_BUCKET` | *(unset)* | Google Cloud Storage bucket for the same archive. It authenticates through the GCP metadata server, so it works on Cloud Run, GCE and GKE only. Can be combined with `INVENTORY_ARCHIVE_DIR`. |
| `INVENTORY_ARCHIVE_PREFIX` | `receive-extract` | Path prefix inside the archive directory or bucket. |

## Self-hosting with Docker

No cloud provider or Cloudflare Access setup is required to run on a lab server, Raspberry Pi, or workstation, provided you read the [security model](#security-model) first:

```sh
cp .env.example .env
# Edit .env with your INVENTORY_ELAB_URL and INVENTORY_ELAB_API_KEY
docker compose up --build
```

The app listens on `http://localhost:8766` (override with `PORT=...`).
Label-extraction photos and results are archived in the `archive` Docker volume, mounted at `/data/archive`.
Mobile browsers require **HTTPS** for rear camera access (`getUserMedia`) on any host other than `localhost`, so expose the container over HTTPS using Tailscale Serve, Caddy, Nginx, or a Cloudflare Tunnel when scanning from phones.

## Deploying to Cloud Run

Adapt `deploy.example.sh` if you prefer Google Cloud Run behind Cloudflare Access.

## Contributing

The canonical repository is <https://gitlab.nfin.bio/pub/nventory>, and merge requests go there.
It is mirrored to <https://github.com/Change-Bio/nventory>, where GitHub Actions runs the tests on every branch.

## License

MIT License — see `LICENSE` and `THIRD_PARTY_NOTICES.md`.
