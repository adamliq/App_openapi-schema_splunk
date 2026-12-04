#!/usr/bin/env bash
# Build an installable Splunk app package: dist/openapi_schema_probe-<version>.tar.gz
set -euo pipefail
cd "$(dirname "$0")"
APP=openapi_schema_probe
VERSION=$(sed -n 's/^version *= *//p' "$APP/default/app.conf" | head -1)
mkdir -p dist
find "$APP" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "$APP" -type d -exec chmod 755 {} +
find "$APP" -type f -exec chmod 644 {} +
COPYFILE_DISABLE=1 tar --owner=0 --group=0 --exclude='.*' --exclude='local' --exclude='*.pyc' \
  -czf "dist/${APP}-${VERSION}.tar.gz" "$APP"
echo "dist/${APP}-${VERSION}.tar.gz"
