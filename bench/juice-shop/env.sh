# Juice Shop: https://github.com/juice-shop/juice-shop
IMAGE=bkimminich/juice-shop:latest
PORT=13000
TARGET=http://127.0.0.1:13000

start() {
    docker run -d --name kb-juice-shop -p "127.0.0.1:$PORT:3000" "$IMAGE" >/dev/null
    wait_for "$TARGET/"
    # A user of our own, so nothing the scan does touches the seeded ones.
    curl -s -o /dev/null -H 'Content-Type: application/json' \
        -d '{"email":"bench@juice.test","password":"Bench-12345","passwordRepeat":"Bench-12345","securityQuestion":{"id":1},"securityAnswer":"bench"}' \
        "$TARGET/api/Users"
}

stop() {
    docker rm -f kb-juice-shop >/dev/null 2>&1 || true
}
