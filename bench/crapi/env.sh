# crAPI: https://github.com/OWASP/crAPI, its Docker Compose deployment.
COMMIT=700f03d12a392d9e408260b4beae72ed02a4a1a4
PORT=8888
TARGET=http://127.0.0.1:8888

compose() {
    docker compose -p kb-crapi -f "$CRAPI_DIR/docker-compose.yml" --env-file "$CRAPI_DIR/.env" "$@"
}

fetch_compose() {
    CRAPI_DIR=${CRAPI_DIR:-$(mktemp -d)}
    if [ ! -f "$CRAPI_DIR/docker-compose.yml" ]; then
        local base=https://raw.githubusercontent.com/OWASP/crAPI/$COMMIT/deploy/docker
        curl -sSfL -o "$CRAPI_DIR/docker-compose.yml" "$base/docker-compose.yml"
        curl -sSfL -o "$CRAPI_DIR/.env" "$base/.env"
    fi
}

start() {
    fetch_compose
    compose up -d --wait >/dev/null 2>&1 || compose up -d >/dev/null
    wait_for "$TARGET/"
    curl -s -o /dev/null -H 'Content-Type: application/json' \
        -d '{"name":"Bench","email":"bench@crapi.test","number":"9876543210","password":"Bench-12345!"}' \
        "$TARGET/identity/api/auth/signup"
}

stop() {
    fetch_compose
    compose down -v >/dev/null 2>&1 || true
}
