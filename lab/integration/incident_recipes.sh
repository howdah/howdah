#!/bin/sh
# Lab for docs/integrations/incident-response.md: php-fpm 8.3 behind nginx with
# the published Howdah, in two throwaway containers.
#   evidence: real upload_exec and risky_env events from a harmless PHP file, read by
#             howdah-manifest.sh and howdah-evidence.sh.
#   shields:  howdah-shields with a real reload and a real cron job.
# Usage: lab/integration/incident_recipes.sh     Needs Docker, and network access
# once to install jq, nginx and cron on top of the image.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${HOWDAH_IMAGE:-ghcr.io/howdah/howdah:1.11.0-php8.3}
OUT="$ROOT/lab/integration/.incident-recipes-out"
N=howdah-recipe-incident
rm -rf "$OUT"; mkdir -p "$OUT"; chmod 777 "$OUT"
cleanup() { docker rm -f $N-evidence $N-shields >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends jq nginx-light cron\n' "$IMAGE" |
  docker build -q -t $N-img - > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
one() {
  docker run --rm --name "$N-$1" -v "$ROOT":/src:ro -v "$OUT":/out $N-img \
    sh /src/lab/integration/incident_recipes_container.sh "$1" > "$OUT/$1.log" 2>&1 ||
    printf 'FAIL\t%s_driver\tcontainer script failed, see %s.log\n' "$1" "$1" >> "$OUT/$1.tsv"
}
one evidence & one shields & wait
cat "$OUT/evidence.tsv" "$OUT/shields.tsv" | tee "$OUT/results.tsv"
pass=$(grep -c '^PASS' "$OUT/results.tsv" || true); fail=$(grep -c '^FAIL' "$OUT/results.tsv" || true)
echo "incident_recipes: $pass PASS, $fail FAIL"
[ "$fail" = 0 ] && [ "$pass" = 20 ]
