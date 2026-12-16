#!/usr/bin/env bash
set -euo pipefail

AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${AGENT_DIR}/dist"
BIN_DIR="${AGENT_DIR}/bin"

mkdir -p "${DIST_DIR}" "${BIN_DIR}"

TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/arm64"
  "darwin/amd64"
)

cd "${AGENT_DIR}"

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  out="${DIST_DIR}/ocula-agent-${GOOS}-${GOARCH}"
  rm -f "${out}"
  echo "[build-dist] building ${out} (CGO_ENABLED=0)..."
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
    go build -trimpath -ldflags="-s -w" -o "${out}" ./cmd/ocula-agent
done

HOST_OS="$(go env GOOS)"
HOST_ARCH="$(go env GOARCH)"
HOST_DIST="${DIST_DIR}/ocula-agent-${HOST_OS}-${HOST_ARCH}"
rm -f "${BIN_DIR}/ocula-agent"
if [[ -f "${HOST_DIST}" ]]; then
  cp "${HOST_DIST}" "${BIN_DIR}/ocula-agent"
else
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN_DIR}/ocula-agent" ./cmd/ocula-agent
fi
chmod +x "${BIN_DIR}/ocula-agent"

(
  awk -F'"' '/^const agentVersion = / {print $2}' cmd/ocula-agent/main.go > "${DIST_DIR}/version.txt"
  test -s "${DIST_DIR}/version.txt"
  cd "${DIST_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum ocula-agent-linux-amd64 ocula-agent-linux-arm64 ocula-agent-darwin-arm64 ocula-agent-darwin-amd64 > checksums.sha256
  else
    shasum -a 256 ocula-agent-linux-amd64 ocula-agent-linux-arm64 ocula-agent-darwin-arm64 ocula-agent-darwin-amd64 > checksums.sha256
  fi
)

echo "[build-dist] complete:"
ls -lh "${DIST_DIR}"
cat "${DIST_DIR}/checksums.sha256"
