#!/usr/bin/env bash
# Build the external disclosure archive without .git or local paths.
#
# Usage:
#   ./package_submission.sh            # writes dist/ragflow-rt01-submission-20261217.tar.gz
#   ./package_submission.sh /path/out  # writes to another directory
#
# The archive contains the submission pack, evidence, PoCs, and reproduction
# script. It excludes .git, dist/, and Python cache files.

set -euo pipefail

PACK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-$PACK/dist}"
mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/ragflow-rt01-submission-20261217.tar.gz"

cd "$PACK"
tar --exclude='.git' --exclude='dist' --exclude='__pycache__' --exclude='*.pyc' \
  -czf "$OUT" \
  README.md AGENTS.md advisory.json PRIORITY.md LICENSE \
  reproduce_all.sh package_submission.sh \
  cve-submission evidence pocs

if tar -tzf "$OUT" | grep -qE '(^|/)\.git(/|$)'; then
  echo "ERROR: archive contains .git" >&2
  exit 1
fi
echo "archive: $OUT"
sha256sum "$OUT"
