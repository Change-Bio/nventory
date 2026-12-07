#!/usr/bin/env bash
# Example deployment script for Google Cloud Run behind Cloudflare Access.
# Supply your own GCP project, region, service account, and secrets via environment variables.
set -euo pipefail
cd "$(dirname "$0")"

: "${GCP_PROJECT:?set GCP_PROJECT to your Google Cloud project ID}"
REGION=${GCP_REGION:-europe-west1}
SERVICE=${CLOUD_RUN_SERVICE:-nventory}
SA=${CLOUD_RUN_SA:-nventory-app@${GCP_PROJECT}.iam.gserviceaccount.com}
IMAGE=${REGION}-docker.pkg.dev/${GCP_PROJECT}/cloud-run-source-deploy/${SERVICE}

: "${INVENTORY_ELAB_URL:?set INVENTORY_ELAB_URL to your eLabFTW URL (e.g. https://elab.example.org)}"
: "${INVENTORY_ACCESS_TEAM_DOMAIN:?set INVENTORY_ACCESS_TEAM_DOMAIN (e.g. https://your-team.cloudflareaccess.com)}"
: "${INVENTORY_ACCESS_AUD:?set INVENTORY_ACCESS_AUD to your Cloudflare Access application AUD}"

ELAB_SECRET=${INVENTORY_ELAB_SECRET:-elabftw-api-key}
TAG=$(git rev-parse --short=7 HEAD)

gcloud builds submit --project="$GCP_PROJECT" --region="$REGION" --tag="${IMAGE}:${TAG}" .

gcloud run deploy "$SERVICE" \
  --image="${IMAGE}:${TAG}" \
  --project="$GCP_PROJECT" --region="$REGION" \
  --service-account="$SA" \
  --port=8080 \
  --cpu=1 --memory=256Mi \
  --min-instances=0 --max-instances=1 \
  --concurrency=80 \
  --quiet \
  --set-secrets="INVENTORY_ELAB_API_KEY=${ELAB_SECRET}:latest" \
  --set-env-vars="INVENTORY_ELAB_URL=${INVENTORY_ELAB_URL},INVENTORY_ACCESS_TEAM_DOMAIN=${INVENTORY_ACCESS_TEAM_DOMAIN},INVENTORY_ACCESS_AUD=${INVENTORY_ACCESS_AUD}"
