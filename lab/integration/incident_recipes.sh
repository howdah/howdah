#!/bin/sh
# Lab for docs/integrations/incident-response.md: php-fpm 8.3 behind nginx with
# the published Howdah, in five throwaway containers.
#   evidence: real upload_exec and risky_env events from a harmless PHP file, read by
#             howdah-manifest.sh and howdah-evidence.sh.
#   shields:  howdah-shields with a real reload, a real cron job, a real fail2ban and
#             a full disk (two tiny tmpfs mounts).
#   state:    damaged and deleted state files, and a fail2ban that is frozen, unreachable,
#             reloaded and restarted.
#   ownpool, samepool: the same while every php-fpm worker of the site is busy, with
#             the check page in a pool of its own, and in the pool of the site.
# Usage: lab/integration/incident_recipes.sh     Needs Docker, and network access
# once to install jq, nginx, cron and fail2ban on top of the image.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${HOWDAH_IMAGE:-ghcr.io/howdah/howdah:1.11.0-php8.3}
OUT="$ROOT/lab/integration/.incident-recipes-out"
N=howdah-recipe-incident
rm -rf "$ROOT/lab/integration/.incident-recipes-out"; mkdir -p "$OUT"; chmod 777 "$OUT"
cleanup() { docker rm -f $N-evidence $N-shields $N-state $N-ownpool $N-samepool >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends jq nginx-light cron fail2ban\n' "$IMAGE" |
  docker build -q -t $N-img - > "$OUT/build.log" 2>&1 || { cat "$OUT/build.log"; exit 1; }
one() {
  part=$1; shift
  docker run --rm --name "$N-$part" "$@" -v "$ROOT":/src:ro -v "$OUT":/out $N-img \
    sh /src/lab/integration/incident_recipes_container.sh "$part" > "$OUT/$part.log" 2>&1 ||
    printf 'FAIL\t%s_driver\tcontainer script failed, see %s.log\n' "$part" "$part" >> "$OUT/$part.tsv"
}
one evidence &
one shields --tmpfs /var/lib/howdah-shields:size=64k --tmpfs /etc/howdah:size=64k,mode=0755 &
one state &
one ownpool & one samepool & wait
cat "$OUT/evidence.tsv" "$OUT/shields.tsv" "$OUT/state.tsv" "$OUT/ownpool.tsv" "$OUT/samepool.tsv" | tee "$OUT/results.tsv"
pass=$(grep -c '^PASS' "$OUT/results.tsv" || true); fail=$(grep -c '^FAIL' "$OUT/results.tsv" || true)
echo "incident_recipes: $pass PASS, $fail FAIL"
[ "$fail" = 0 ] && [ "$pass" = 69 ]
