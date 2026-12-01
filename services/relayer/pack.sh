#!/bin/sh
# Assembles a minimal build context for the relayer container in $1.
set -e
OUT="$1"; ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
rm -rf "$OUT" && mkdir -p "$OUT/packages" "$OUT/services" "$OUT/deployments"
cp -r "$ROOT/packages/sdk" "$OUT/packages/sdk"
cp -r "$ROOT/services/relayer" "$OUT/services/relayer"
cp "$ROOT/deployments/diana.json" "$OUT/deployments/"
cp "$ROOT/services/relayer/Dockerfile" "$OUT/Dockerfile"
rm -rf "$OUT/packages/sdk/node_modules" "$OUT/services/relayer/node_modules"
cat > "$OUT/package.json" <<JSON
{ "name": "cutaway-relayer-image", "private": true, "type": "module",
  "workspaces": ["packages/*", "services/*"],
  "overrides": { "@scure/base@^2.0.0": "2.2.0" } }
JSON
printf 'node_modules\n' > "$OUT/.dockerignore"
echo "context ready: $OUT"
