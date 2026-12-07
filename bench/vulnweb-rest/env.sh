# Invicti's deliberately vulnerable REST API, a public test site:
# http://rest.vulnweb.com, reset every midnight UTC. Remote, so it is
# scanned gently and without a callback server.
TARGET=http://rest.vulnweb.com
PORT=80
SCOPE_ARGS="--host rest.vulnweb.com --port 80"
SCAN_HOST=rest.vulnweb.com
NO_CALLBACKS=1
RATE=5
CONCURRENCY=2

start() {
    wait_for "$TARGET/"
}

stop() {
    :
}
