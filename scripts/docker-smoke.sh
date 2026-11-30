#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${1:-incapsula-logs-downloader:smoke}
NAME=ild-smoke-$$
WORK=$(mktemp -d)
PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("", 0)); print(s.getsockname()[1])')
SERVER_PID=""

cleanup() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" >/dev/null 2>&1 || true; fi
    rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

docker build -q -t "$IMAGE" -f "$ROOT/dockerfile" "$ROOT" >/dev/null
docker run --rm --entrypoint python "$IMAGE" -c "import M2Crypto, Crypto, requests, urllib3, certifi; print('imports ok')"

mkdir -p "$WORK/www" "$WORK/cfg" "$WORK/data"
python3 -m http.server "$PORT" --directory "$WORK/www" >/dev/null 2>&1 &
SERVER_PID=$!
sed -e "s|^IMPERVA_API_URL=.*|IMPERVA_API_URL=http://host.docker.internal:$PORT/1_2/|" \
    "$ROOT/config/Settings.Config.template" > "$WORK/cfg/Settings.Config"

docker run -d --name "$NAME" --user "$(id -u):$(id -g)" --add-host=host.docker.internal:host-gateway \
    -v "$WORK/cfg:/cfg" -v "$WORK/data:/data" \
    -e IMPERVA_INCOMING_DIR=/data/incoming -e IMPERVA_PROCESS_DIR=/data/process -e IMPERVA_ARCHIVE_DIR=/data/archive \
    "$IMAGE" python3 /usr/local/bin/LogsDownloader.py -c /cfg -l /data/logs >/dev/null
sleep 4
test "$(docker inspect -f '{{.State.Running}}' "$NAME")" = "true"

START=$(date +%s)
docker stop -t 10 "$NAME" >/dev/null
ELAPSED=$(( $(date +%s) - START ))
EXIT_CODE=$(docker inspect -f '{{.State.ExitCode}}' "$NAME")
echo "docker stop took ${ELAPSED}s, exit code ${EXIT_CODE}"
test "$EXIT_CODE" = "0"
test "$ELAPSED" -lt 10
echo "docker smoke test passed"
