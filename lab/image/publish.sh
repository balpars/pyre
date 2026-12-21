#!/usr/bin/env bash
# Publishes a prebuilt lab image as a GitHub release. The image becomes public, and a public file can
# be copied before it is deleted again, so nothing is uploaded unless check_image.py passes on this
# very file, right now, and you type the tag to confirm.
#
#   bash lab/image/publish.sh dist/lab-image/pyre-lab-arm64-<date>.qcow2 <tag> [--dry-run]
#
# --dry-run runs every check and stops before the upload.
set -euo pipefail

FILE="${1:?usage: publish.sh <image.qcow2> <tag> [--dry-run]}"
TAG="${2:?usage: publish.sh <image.qcow2> <tag> [--dry-run]}"
DRY="${3:-}"
REPO="${PYRE_RELEASE_REPO:-balpars/pyre}"
HERE="$(cd "$(dirname "$0")" && pwd)"
NAME="$(basename "$FILE")"
die() { echo "publish.sh: $*" >&2; exit 1; }
sum() { if command -v shasum >/dev/null; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -d' ' -f1; }

[[ -z "$DRY" || "$DRY" == "--dry-run" ]] || die "unknown option: $DRY"
[[ "$TAG" =~ ^[A-Za-z0-9._-]+$ ]] || die "not a tag: $TAG"
[[ "$NAME" =~ ^pyre-lab-(arm64|amd64)-[0-9]{8}\.qcow2$ ]] || die "not a lab image file name: $NAME"
[[ -f "$FILE" ]] || die "no such file: $FILE"
[[ -f "$FILE.sha256" ]] || die "$NAME.sha256 is missing (build.sh writes it)"

BEFORE=$(sum "$FILE")
[[ "$(cat "$FILE.sha256")" == "$BEFORE  $NAME" ]] \
  || die "$NAME.sha256 must hold this image's checksum and its file name, nothing else"

python3 -I "$HERE/check_image.py" "$FILE" || die "the image did not pass the check, nothing was uploaded"
[[ "$(sum "$FILE")" == "$BEFORE" ]] || die "the image changed during the check"
echo "sha256 $BEFORE"

if [[ -n "$DRY" ]]; then echo "dry run: would publish $NAME as $REPO release $TAG"; exit 0; fi
[[ -t 0 ]] || die "publishing needs a person at the terminal"
command -v gh >/dev/null || die "the GitHub CLI (gh) is missing"
echo "This makes $NAME public at https://github.com/$REPO/releases/tag/$TAG"
read -r -p "Type the tag to publish: " ANSWER
[[ "$ANSWER" == "$TAG" ]] || die "not confirmed, nothing was uploaded"
gh release create "$TAG" "$FILE" "$FILE.sha256" --repo "$REPO" --title "Lab image $TAG" \
  --notes "Prebuilt lab image for Create lab and Reset lab. See lab/image/README.md. sha256: $BEFORE"
echo "Now add the entry to lab/image/images.yaml with url https://github.com/$REPO/releases/download/$TAG/$NAME"
