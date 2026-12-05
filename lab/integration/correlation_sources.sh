#!/bin/sh
# Howdah correlation-sources integration test (host driver).
#
# Runs correlation_sources_container.sh in a howdah-dev-php<ver> image: the
# input_reaches_sink sources added after 1.8 (JSON body string values, the raw
# body, request headers), the table policy, the unserialize and outbound-call
# targets, Layer 2 on JSON string values, and when a body is known relative to
# the script (POST: before it; PUT: when the script reads php://input).
# Harmless fixtures only (marker strings, a serialized stdClass, a loopback
# URL served inside the container).
#
# Usage (repo root):
#   lab/integration/correlation_sources.sh                      # PHP 8.3, built-in server
#   IMAGE=howdah-dev-php7.4 FEATURE=php7 lab/integration/correlation_sources.sh
#   IMAGE=howdah-dev-php5.6 FEATURE=php5 lab/integration/correlation_sources.sh
#   SAPI=fpm lab/integration/correlation_sources.sh             # php-fpm behind nginx
#
# SAPI=fpm needs nginx:1.27-alpine (the fcgi_drain lab's sidecar and config).
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE="${IMAGE:-howdah-dev-php8.3}"
FEATURE="${FEATURE:-php8}"
SAPI="${SAPI:-cli-server}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:1.27-alpine}"
VOL="howdah-cs-target-$IMAGE"

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "missing image $IMAGE (see lab/images/dev.Dockerfile)"; exit 1; }

if [ "$SAPI" != fpm ]; then
  exec docker run --rm -v "$ROOT":/src:ro -v "$VOL":/tmp/t -e CARGO_TARGET_DIR=/tmp/t \
    "$IMAGE" sh /src/lab/integration/correlation_sources_container.sh "$FEATURE" cli-server
fi

docker image inspect "$NGINX_IMAGE" >/dev/null 2>&1 || { echo "missing image $NGINX_IMAGE"; exit 1; }
OD="$ROOT/lab/integration/.correlation-sources-out"
mkdir -p "$OD"; chmod 777 "$OD"; : > "$OD/nginx.err"; chmod 666 "$OD/nginx.err"
P="howdah-cs-$$"
cleanup() { docker rm -f "$P-nginx" "$P" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
docker run -d --name "$P" -v "$ROOT":/src:ro -v "$OD":/out -v "$VOL":/tmp/t "$IMAGE" sleep infinity >/dev/null
docker exec "$P" mkdir -p /work/app
docker run -d --name "$P-nginx" --network "container:$P" --volumes-from "$P" \
  -v "$ROOT/lab/integration/fcgi_drain_nginx.conf":/etc/nginx/nginx.conf:ro "$NGINX_IMAGE" >/dev/null
docker exec -e CARGO_TARGET_DIR=/tmp/t "$P" sh /src/lab/integration/correlation_sources_container.sh "$FEATURE" fpm
