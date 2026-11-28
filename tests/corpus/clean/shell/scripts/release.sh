#!/usr/bin/env bash
# Build release archives for every target listed in targets.txt.
set -euo pipefail

readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly OUT="${OUT_DIR:-$ROOT/dist}"
VERSION="${1:?usage: release.sh VERSION}"

log() {
  printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2
}

build_target() {
  local target="$1"
  local name="app-${VERSION}-${target}"
  log "building ${name}"
  mkdir -p "${OUT}/${name}"
  cp "${ROOT}/README.md" "${ROOT}/LICENSE" "${OUT}/${name}/"
  tar -C "${OUT}" -czf "${OUT}/${name}.tar.gz" "${name}"
  (cd "${OUT}" && sha256sum "${name}.tar.gz" >> SHA256SUMS)
}

main() {
  if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    log "not a version: ${VERSION}"
    exit 2
  fi
  : > "${OUT}/SHA256SUMS" 2>/dev/null || { mkdir -p "${OUT}"; : > "${OUT}/SHA256SUMS"; }
  while IFS= read -r target; do
    [[ -z "${target}" || "${target}" == \#* ]] && continue
    build_target "${target}"
  done < "${ROOT}/targets.txt"
  log "done: $(wc -l < "${OUT}/SHA256SUMS") archives"
}

main "$@"
