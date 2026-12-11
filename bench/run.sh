#!/usr/bin/env bash
# Runs the benchmark against one target: bench/run.sh juice-shop
#
# Starts the target in Docker and a callback server on this machine,
# then does what a tester would: log in, crawl, send the requests a
# person browsing the application would capture, and run an active scan
# of everything in history. Findings are scored against the target's
# list of known flaws. See bench/README.md for the method.
#
# Needs Docker, curl, python3 and a built krypton (set KRYPTON to its
# path if it is not on PATH).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
app=${1:?usage: bench/run.sh <target>}
krypton=${KRYPTON:-krypton}
work=${BENCH_WORK:-$here/../target/bench}/$app
oast_port=${OAST_PORT:-18080}
# How the target's containers reach this machine.
oast_host=${OAST_HOST:-host.docker.internal}
python=${PYTHON:-python3}

wait_for() {
    for _ in $(seq 1 120); do
        if curl -sk -o /dev/null "$1"; then
            return 0
        fi
        sleep 2
    done
    echo "$1 did not answer" >&2
    return 1
}

# shellcheck source=/dev/null
source "$here/$app/env.sh"
crawl=()
[ -n "${CRAWL_EXCLUDE:-}" ] && crawl=(--exclude "$CRAWL_EXCLUDE")

oast_pid=""
cleanup() {
    [ -n "$oast_pid" ] && kill "$oast_pid" 2>/dev/null || true
    [ -z "${KEEP:-}" ] && stop
}
trap cleanup EXIT

echo "== starting $app"
stop
# start may write a role of its own and point ROLE_FILE at it.
ROLE_FILE=$here/$app/role.json
start
role=()
[ -f "$ROLE_FILE" ] && role=(--role user)

rm -rf "$work"
mkdir -p "$(dirname "$work")"
"$krypton" init "$work" >/dev/null
cd "$work"
# A remote target sets SCOPE_ARGS; local ones are on this machine.
# shellcheck disable=SC2086
"$krypton" scope add include ${SCOPE_ARGS:---ip 127.0.0.1 --port $PORT} >/dev/null

# A remote target cannot reach a callback server on this machine.
if [ -z "${NO_CALLBACKS:-}" ]; then
    token=$("$python" -c 'import secrets; print(secrets.token_hex(16))')
    "$krypton" oast serve --http "0.0.0.0:$oast_port" --token "$token" >oast.log 2>&1 &
    oast_pid=$!
    "$krypton" oast set --server "http://127.0.0.1:$oast_port" \
        --probe-url "http://$oast_host:$oast_port" --token "$token" --wait 15 >/dev/null
fi

if [ ${#role[@]} -gt 0 ]; then
    "$krypton" roles set "$ROLE_FILE" >/dev/null
    if grep -q '"login"' "$ROLE_FILE"; then
        "$krypton" roles login user
    fi
fi

echo "== crawling, logged in"
"$krypton" crawl --seed "$TARGET/" --depth 3 "${crawl[@]}" "${role[@]}" \
    --rate "${RATE:-20}" --concurrency "${CONCURRENCY:-4}" --max 3000 --show 0 >crawl.log

echo "== sending the browsing requests"
for request in "$here/$app"/requests/*.http; do
    "$krypton" send --target "$TARGET" -f "$request" "${role[@]}" >/dev/null
done

echo "== scanning"
start_time=$(date +%s)
# The DOM check needs a Chrome or Edge; NO_DOM skips it.
dom=(--dom)
[ -n "${NO_DOM:-}" ] && dom=()
"$krypton" scan --host "${SCAN_HOST:-127.0.0.1}" --limit 5000 --include-unsafe "${role[@]}" \
    "${dom[@]}" --rate "${RATE:-20}" --concurrency "${CONCURRENCY:-4}" --max 100000 | tee scan.log
echo "scan took $(($(date +%s) - start_time)) s" | tee -a scan.log

"$krypton" findings list --json --limit 1000 >findings.json
"$python" "$here/score.py" "$here/$app/expected.json" findings.json | tee score.md
