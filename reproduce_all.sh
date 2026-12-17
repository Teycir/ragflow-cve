#!/usr/bin/env bash
# Self-verifying reproduction for RAGFlow RT-01 (Nace NDI OCR SSRF).
#
# Usage:
#   ./reproduce_all.sh            # uses a local checkout if present, else fetches the pinned commit
#   SRC=/path/to/ragflow ./reproduce_all.sh
#   KEEP=1 ./reproduce_all.sh     # keep the temporary checkout
#
# Exits 0 and prints "ALL POCS PASSED" only if all three Go tests pass and
# their output contains the expected evidence markers.

set -euo pipefail

PACK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMIT="9f68f4f8b38ca9c1e5f482d5df2b991f9ad648d5"
UPSTREAM="https://github.com/infiniflow/ragflow.git"
WORK="$(mktemp -d)"
CLEANUP_FILES=()

cleanup() {
  for f in "${CLEANUP_FILES[@]:-}"; do
    [ -n "$f" ] && rm -f "$f"
  done
  if [ "${KEEP:-0}" != "1" ] && [ "${CLONED:-0}" = "1" ]; then
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

if [ -z "${SRC:-}" ]; then
  if [ -d "$HOME/audits/ragflow/.git" ] && \
     [ "$(git -C "$HOME/audits/ragflow" rev-parse HEAD 2>/dev/null || true)" = "$COMMIT" ]; then
    SRC="$HOME/audits/ragflow"
  else
    SRC="$WORK/ragflow"
    echo "[*] fetching pinned commit $COMMIT into $SRC"
    git init -q "$SRC"
    git -C "$SRC" remote add origin "$UPSTREAM"
    git -C "$SRC" fetch -q --depth 1 origin "$COMMIT"
    git -C "$SRC" checkout -q FETCH_HEAD
    CLONED=1
  fi
fi

if [ ! -f "$SRC/go.mod" ]; then
  echo "ERROR: $SRC is not a RAGFlow checkout" >&2
  exit 2
fi
if [ "$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)" != "$COMMIT" ]; then
  echo "WARNING: $SRC is not at $COMMIT (continuing anyway)" >&2
fi

echo "[*] RAGFlow source: $SRC"
echo "[*] copying PoCs into the checkout"

copy_poc() {
  local src="$1" dst="$2"
  cp "$src" "$dst"
  CLEANUP_FILES+=("$dst")
}
copy_poc "$PACK/pocs/zz_probe_nace_ndi_ssrf_test.go" "$SRC/internal/entity/models/zz_probe_nace_ndi_ssrf_test.go"
copy_poc "$PACK/pocs/zz_probe_nace_ndi_chain_test.go" "$SRC/internal/service/zz_probe_nace_ndi_chain_test.go"
copy_poc "$PACK/pocs/zz_probe_nace_ndi_http_test.go" "$SRC/internal/handler/zz_probe_nace_ndi_http_test.go"

run_test() {
  local name="$1" pkg="$2" run="$3"
  local log="$WORK/$name.log"
  echo
  echo "=== $name ==="
  (cd "$SRC" && CGO_ENABLED=0 go test "$pkg" -run "$run" -count=1 -v) | tee "$log"
  if ! grep -q -- "--- PASS: $run" "$log"; then
    echo "ERROR: $name did not pass" >&2
    exit 1
  fi
}

run_test "model-level" "./internal/entity/models" "TestZZProbeNaceNDILoopbackAndErrorLeak"
run_test "service-level" "./internal/service" "TestZZProbeNaceNDIServiceE2E"
run_test "http-e2e" "./internal/handler" "TestZZProbeNaceNDIHTTPE2E"

echo
echo "[*] checking evidence markers"
MODEL_LOG="$WORK/model-level.log"
SERVICE_LOG="$WORK/service-level.log"
HTTP_LOG="$WORK/http-e2e.log"

grep -q "INTERNAL-ONLY-MARKER-9f3a" "$MODEL_LOG" || { echo "ERROR: model-level error leak marker missing" >&2; exit 1; }
grep -q "negative control: strict AssertURLSafe rejects loopback" "$SERVICE_LOG" || { echo "ERROR: negative control missing" >&2; exit 1; }
for m in POST GET DELETE; do
  grep -q "loopback saw: $m /internal/admin?x=1" "$HTTP_LOG" || { echo "ERROR: http-e2e missing $m on attacker path" >&2; exit 1; }
  grep -q "loopback saw: $m /internal/admin?x=1" "$SERVICE_LOG" || { echo "ERROR: service-level missing $m on attacker path" >&2; exit 1; }
done
grep -q "PROBE-2XX" "$HTTP_LOG" || { echo "ERROR: http-e2e error reflection missing" >&2; exit 1; }

echo "ALL POCS PASSED"
