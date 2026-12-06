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
    # The login form carries a CSRF token, which a single-request login
    # macro cannot fetch first, so the role gets a session made here.
    curl -s -c "$jar" -b "$jar" -o /dev/null \
        -d "username=admin&password=password&Login=Login&user_token=$(token_from "$TARGET/login.php")" \
        "$TARGET/login.php"
    session=$(awk '$6 == "PHPSESSID" { print $7 }' "$jar")
    ROLE_FILE=$(mktemp)
    printf '{"name":"user","headers":["Cookie: PHPSESSID=%s; security=low"]}\n' "$session" >"$ROLE_FILE"
}

stop() {
    docker rm -f kb-dvwa >/dev/null 2>&1 || true
}
