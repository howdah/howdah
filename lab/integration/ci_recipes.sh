#!/bin/sh
# Lab for docs/integrations/testing-with-howdah.md, with the published image.
#   gate:  a tiny app's tests under howdah-gate.sh: known events pass, a new shell
#          command fails, an updated baseline passes, no Howdah is an error.
#   scan:  OWASP ZAP against our own throwaway app on a network without a way out;
#          reached.php must name the careless page and only that one.
#   workflow: actionlint reads github-actions.yml.
# Usage: lab/integration/ci_recipes.sh     Needs Docker; pulls the images once.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${HOWDAH_IMAGE:-ghcr.io/howdah/howdah:1.11.0-php8.3}
ZAP_IMAGE=${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:2.17.1}
LINT_IMAGE=${LINT_IMAGE:-rhysd/actionlint:1.7.7}
OUT="$ROOT/lab/integration/.ci-recipes-out"
N=howdah-recipe-ci
rm -rf "$OUT"; mkdir -p "$OUT/scan"; chmod 777 "$OUT" "$OUT/scan"
cleanup() {
  docker rm -f $N-gate $N-app $N-zap $N-lint >/dev/null 2>&1 || true
  docker network rm $N-net >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
row() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$OUT/$4.tsv"; echo "  $1  $2: $3"; }

gate() {
  docker run --rm --name $N-gate -v "$ROOT":/src:ro -v "$OUT":/out "$IMAGE" \
    sh /src/lab/integration/ci_recipes_container.sh gate > "$OUT/gate.log" 2>&1 ||
    row FAIL gate_driver 'container script failed, see gate.log' gate
}

scan() {
  docker network create --internal $N-net >/dev/null
  docker run -d --name $N-app --network $N-net --network-alias app -v "$ROOT":/src:ro -v "$OUT/scan":/out \
    "$IMAGE" sh /src/lab/integration/ci_recipes_container.sh app >/dev/null
  i=0; until docker exec $N-app curl -fsS http://127.0.0.1:8000/ >/dev/null 2>&1; do
    i=$((i+1)); [ $i -lt 30 ] || { row FAIL scan_app 'app did not start' scan; return; }; sleep 1; done
  docker run --rm --name $N-zap --network $N-net -v "$ROOT/docs/integrations/ci/zap-plan.yaml":/zap/zap-plan.yaml:ro -v "$OUT/scan":/zap/wrk \
    "$ZAP_IMAGE" zap.sh -cmd -silent -autorun /zap/zap-plan.yaml > "$OUT/zap.log" 2>&1 || true
  if grep -q 'Automation plan succeeded' "$OUT/zap.log"; then row PASS scan_ran 'the ZAP plan succeeded' scan
  else row FAIL scan_ran 'see zap.log' scan; fi
  rc=0; docker exec $N-app php /src/docs/integrations/ci/reached.php /out/events.log > "$OUT/reached.txt" || rc=$?
  hit=$(sed -n '/^Reached/,/^Odd/p' "$OUT/reached.txt" | grep 'request(s)' || true)
  if [ $rc = 1 ] && [ "$(printf '%s\n' "$hit" | wc -l)" = 1 ] &&
     printf '%s' "$hit" | grep -q 'sql_injection_at_query  /careless.php  in /app/careless.php$'
  then row PASS scan_reached "only the careless page:$hit" scan
  else row FAIL scan_reached "exit $rc: $hit" scan; fi
  if sed -n '/^Odd/,$p' "$OUT/reached.txt" | grep -q ' /bound.php$'
  then row PASS scan_odd_only 'the bound query got odd input and is not listed as reached' scan
  else row FAIL scan_odd_only 'no odd input seen for /bound.php' scan; fi
}

lint() {
  if docker run --rm --name $N-lint -v "$ROOT/docs/integrations/ci/github-actions.yml":/w.yml:ro \
    "$LINT_IMAGE" -no-color /w.yml > "$OUT/lint.log" 2>&1
  then row PASS workflow_lint 'actionlint has no complaint' lint
  else row FAIL workflow_lint 'see lint.log' lint; fi
}

gate & scan & lint & wait
cat "$OUT/gate.tsv" "$OUT/scan.tsv" "$OUT/lint.tsv" > "$OUT/results.tsv" 2>/dev/null || true
pass=$(grep -c '^PASS' "$OUT/results.tsv" || true); fail=$(grep -c '^FAIL' "$OUT/results.tsv" || true)
echo; cat "$OUT/reached.txt" 2>/dev/null || true; echo
echo "ci_recipes: $pass PASS, $fail FAIL"
[ "$fail" = 0 ] && [ "$pass" = 13 ]
