#!/bin/bash
set -euo pipefail

usage() {
  echo "usage: chrome.sh --display DISPLAY --url URL [--keep-profile] [--component-update] [--env NAME=VALUE]... [-- chrome flags...]" >&2
  exit 1
}

display=
url=
keep=0
environment=()
offline_flags=(--disable-background-networking --disable-component-update)
profile=/stand/profiles/browser

while [ $# -gt 0 ]; do
  case $1 in
    --display) display=$2; shift 2 ;;
    --url) url=$2; shift 2 ;;
    --keep-profile) keep=1; shift ;;
    --component-update) offline_flags=(--component-updater=fast-update); shift ;;
    --env) environment+=("$2"); shift 2 ;;
    --) shift; break ;;
    *) usage ;;
  esac
done

[ -n "$display" ] && [ -n "$url" ] || usage

if [ "$keep" -eq 0 ]; then
  rm -rf "$profile"
fi
mkdir -p "$profile"

exec env DISPLAY="$display" ${environment[@]+"${environment[@]}"} google-chrome \
  --no-sandbox --test-type --disable-gpu --disable-dev-shm-usage --disable-infobars \
  --no-first-run --no-default-browser-check --disable-search-engine-choice-screen \
  "${offline_flags[@]}" \
  --disable-domain-reliability \
  --disable-client-side-phishing-detection \
  --disable-breakpad \
  --disable-sync \
  --allow-browser-signin=false \
  --safebrowsing-disable-auto-update \
  --metrics-recording-only \
  --no-pings \
  --no-service-autorun \
  --disable-features=OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,Translate,AutofillServerCommunication,InterestFeedContentSuggestions,PrivacySandboxSettings4 \
  --user-data-dir="$profile" \
  "$@" \
  "$url"
