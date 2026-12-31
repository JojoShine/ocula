#!/usr/bin/env bash
# Build an independent Linux amd64 release. No access to an installed stack or its volumes.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ $# == 0 || ( $# == 1 && $1 == --rebuild-live ) ]] || { echo '用法：bash deploy/package-full.sh [--rebuild-live]' >&2; exit 1; }
out=deploy/dist/ocula-full-linux-amd64
mkdir -p deploy/dist
[[ ! -e $out && ! -e $out.tar.gz ]] || { echo '请先移走已有完整发行包' >&2; exit 1; }
work=$(mktemp -d "$PWD/deploy/dist/.package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
release=$work/ocula-full-linux-amd64
src=$work/src
mkdir -p "$src/deploy/engines/packages" "$release/full/engines" "$release/nginx"
# Keep untracked files, the deployment tree, credentials and business data out of the build context.
git ls-files -z Dockerfile .dockerignore agent windows-agent web docs/Guide.md deploy/engines deploy/guard \
  deploy/docker-entrypoint.sh deploy/standalone.sh deploy/standalone-agent.cjs |
  rsync -a --from0 --files-from=- ./ "$src/"
# A reviewed exception belongs only to the site that approved it. Leave immutable
# Prisma migrations intact, but install no active site exceptions or test fixtures.
printf '%s\n' '{"host":"","routes":[]}' > "$src/web/src/lib/reviewed-sites.json"
printf 'package detector\n\nconst reviewedSite = ""\n' > "$src/agent/internal/detector/reviewed_site.go"
find "$src/web/src" -type f \( -name '*.test.ts' -o -name '*.test.tsx' \) -delete
for name in runtime zap suricata live; do
  cp "deploy/engines/packages/$name.tgz" "$src/deploy/engines/packages/"
done
if [[ ${1:-} == --rebuild-live ]]; then
  docker buildx build --platform linux/amd64 --output "type=local,dest=$work/relay" \
    -f deploy/full/relay.Dockerfile "$src/deploy/engines/live"
  python3 -I -B deploy/full/rebuild-live.py "$src/deploy/engines/packages/live.tgz" \
    "$src/web/src/lib/engine-catalog.json" "$work/relay/send"
fi
python3 -I - "$src" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
for key, meta in json.loads((root/'web/src/lib/engine-catalog.json').read_bytes()).items():
    path = root/'deploy/engines/packages'/(key+'.tgz')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            digest.update(chunk)
    if path.stat().st_size != meta['size'] or digest.hexdigest() != meta['sha256']:
        sys.exit('引擎包与清单不匹配 '+key)
PY
cp deploy/{install.sh,agent-tls.sh,docker-compose.prod.yml,docker-compose.agent-tls.yml} "$release/"
cp deploy/nginx/agent-tls.conf "$release/nginx/"
cp deploy/full/{compose.yml,register.cjs,setup.sh,engines.py} "$release/full/"
cp "$src/web/src/lib/engine-catalog.json" "$release/full/"
cp "$src"/deploy/engines/{manage.py,worker.py,sample.py,policies.yml,visits.yaml,passive.yaml,evaluate.py,offline.py,crowd.py,crs.py,ocula-passive.service,ocula-passive.timer} "$release/full/engines/"
cp docs/Fresh-Full.md "$release/README.md"
cp "$src/docs/Guide.md" "$release/Guide.md"
cp "$src/deploy/engines/ocula.yar" "$release/full/"
tag=$(openssl rand -hex 8)
images=("ocula-full:web-$tag" "ocula-full:postgres-$tag" "ocula-full:nginx-$tag")
docker buildx build --load --platform linux/amd64 --provenance=false --target production -t "${images[0]}" "$src"
for item in 1 2; do
  base=postgres:16-alpine
  if [[ $item == 2 ]]; then base=nginx:stable-alpine; fi
  printf 'FROM %s\n' "$base" | docker buildx build --load --platform linux/amd64 --provenance=false -t "${images[$item]}" -
done
printf '%s\n' "${images[@]}" > "$release/full/images"
docker image save -o "$release/images.tar" "${images[@]}"
checksum=(shasum -a 256)
if command -v sha256sum >/dev/null; then checksum=(sha256sum); fi
(cd "$release" && find . -type f ! -name SHA256SUMS -exec "${checksum[@]}" {} + > SHA256SUMS)
COPYFILE_DISABLE=1 tar -C "$work" -czf "$work/release.tar.gz" ocula-full-linux-amd64
mv "$work/release.tar.gz" "$out.tar.gz"
(cd deploy/dist && "${checksum[@]}" ocula-full-linux-amd64.tar.gz > ocula-full-linux-amd64.tar.gz.sha256)
echo "$out.tar.gz"
