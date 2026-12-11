# DVWA 1.10: https://github.com/digininja/DVWA, security level "low".
IMAGE=vulnerables/web-dvwa:latest
PORT=13001
TARGET=http://127.0.0.1:13001
# The CSRF page changes the admin password with a GET form.
CRAWL_EXCLUDE='logout|csrf|setup\.php|security\.php'

token_from() {
    curl -s -c "$jar" -b "$jar" "$1" | grep -o "user_token' value='[^']*" | sed "s/.*value='//"
}

start() {
    docker run -d --name kb-dvwa -p "127.0.0.1:$PORT:80" "$IMAGE" >/dev/null
    wait_for "$TARGET/login.php"
    jar=$(mktemp)
    curl -s -c "$jar" -b "$jar" -o /dev/null \
        -d "create_db=Create+%2F+Reset+Database&user_token=$(token_from "$TARGET/setup.php")" \
        "$TARGET/setup.php"
    # The role's login fetches the login page first for its CSRF token
    # (role.json), so nothing more is needed here.
}

stop() {
    docker rm -f kb-dvwa >/dev/null 2>&1 || true
}
