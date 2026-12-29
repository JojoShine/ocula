#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
name=ocula-windows-amd64
checksum=(shasum -a 256)
if command -v sha256sum >/dev/null; then checksum=(sha256sum); fi
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
ldflags="-s -w"
go build -trimpath -buildvcs=false -ldflags="$ldflags" -o "$stage/ocula-windows.exe" .
awk -F'"' '/^const version = / {print $2}' client.go > "$stage/VERSION"
test -s "$stage/VERSION"
cp config.example.json install.ps1 README.md "$stage/"
cp "$(go list -m -f '{{.Dir}}' golang.org/x/sys)/LICENSE" "$stage/LICENSE-x-sys.txt"
for dep in github.com/go-ole/go-ole github.com/tailscale/wf go4.org/netipx; do
  cp "$(go list -m -f '{{.Dir}}' "$dep")/LICENSE" "$stage/LICENSE-${dep##*/}.txt"
done
cp "$(go env GOROOT)/LICENSE" "$stage/LICENSE-Go.txt"
(
  cd "$stage"
  "${checksum[@]}" ocula-windows.exe install.ps1 > SHA256SUMS
  COPYFILE_DISABLE=1 zip -q -X "$name.zip" ocula-windows.exe install.ps1 config.example.json README.md LICENSE-*.txt VERSION SHA256SUMS
)
mv "$stage/$name.zip" dist/
(cd dist && "${checksum[@]}" "$name.zip" > "$name.zip.sha256")
go build -tags setup -trimpath -buildvcs=false -ldflags="$ldflags -H=windowsgui" -o "$stage/$name-setup.exe" .
mv "$stage/$name-setup.exe" dist/
(cd dist && "${checksum[@]}" "$name-setup.exe" > "$name-setup.exe.sha256")
