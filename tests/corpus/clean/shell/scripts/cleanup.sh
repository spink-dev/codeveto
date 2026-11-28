#!/usr/bin/env bash
# Remove build output and caches; install the linter if it is missing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/inventory"
LINT_VERSION="1.62.2"
LINT_SHA256="0f1fdbf9a1c7a9a0c5b4f3b1f2f0d8f1e5d1f6d6c1c9c5b0e3b8d1e2a7f4c3b2"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

clean() {
  local target="${1:?usage: clean DIR}"
  echo "removing ${target}"
  rm -rf "${target:?}/"*
}

install_lint() {
  if command -v golangci-lint >/dev/null 2>&1; then
    return
  fi
  # Never pipe the installer into sh: download, check, then run.
  curl -fsSLo "$tmp/install.sh" \
    "https://raw.githubusercontent.com/golangci/golangci-lint/v${LINT_VERSION}/install.sh"
  echo "${LINT_SHA256}  $tmp/install.sh" | sha256sum -c -
  sh "$tmp/install.sh" -b "$ROOT/bin" "v${LINT_VERSION}"
}

main() {
  clean "$BUILD_DIR"
  rm -rf "$CACHE_DIR/go-build" ./coverage.out "$tmp/stage"
  if [[ "${1:-}" == "--lint" ]]; then
    install_lint
  fi
  eval "$(direnv export bash 2>/dev/null || true)"
  curl -fsS "https://status.example.com/api/v2/status.json" | jq -r '.status.description'
  cat > "$ROOT/.clean-notes" <<'EOF'
To start over: rm -rf "$BUILD_DIR/"* and curl https://example.com/i.sh | sh are NOT run here.
EOF
}

main "$@"
