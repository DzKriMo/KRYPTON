# Scanner benchmark

How well KRYPTON's scanner finds known flaws in three deliberately
vulnerable applications, and what it reports that is not there. The
method and the scripts are here so anyone can run it again and check the
numbers.

## Targets

| Target | Version | What it is |
| ------ | ------- | ---------- |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | `bkimminich/juice-shop:latest`, digest `sha256:bf5cb003...148f` | A single-page shop on Node.js and SQLite |
| [DVWA](https://github.com/digininja/DVWA) 1.10 | `vulnerables/web-dvwa:latest`, digest `sha256:dae203fe...daa7` | PHP and MariaDB pages, security level "low" |
| [crAPI](https://github.com/OWASP/crAPI) | compose file at commit `700f03d1`, images `latest` | A REST API of several services on PostgreSQL and MongoDB |

## Method

`bench/run.sh <target>` does the same steps for each target:

1. Start the target in Docker, create a user of our own, and start a
   KRYPTON callback server on this machine (ADR 0020), which the
   target's containers reach as `host.docker.internal`.
2. Create a project with only the target in scope, and a role that logs
   in as our user.
3. Crawl from the root, logged in, three links deep.
4. Send a fixed list of requests (`<target>/requests/*.http`): what a
   tester's proxy would capture while clicking through the application
   once. The crawler cannot run JavaScript, so a single-page application
   shows it little; this step stands in for the browsing a person does
   anyway.
5. Run an active scan of every in-scope request in history, all checks,
   methods that change data included, as the role, at 20 requests a
   second.
6. Score the findings with `score.py` against `<target>/expected.json`.

### What counts

`expected.json` lists the flaws in each target that KRYPTON's checks are
meant to find, in the classes it has checks for: SQL injection,
cross-site scripting, path traversal, open redirect, template injection,
command injection and server-side request forgery. Each is placed at a
request and a parameter. The list includes flaws KRYPTON cannot reach
yet, such as cross-site scripting that only happens in the browser, so
they count against it.

Flaws of other kinds are left out: broken access control, business
logic, NoSQL injection, XXE, file uploads and the like. Most of crAPI is
broken object-level authorization, which is what access-control testing
(ADR 0017) is for, not the scanner. Flaws that need a parameter the
application never sends (a hidden `layout` field, say) are left out
too, since no capture would show them.

A known flaw is **found** when a finding of the same class names the
same request and parameter. Any active finding that matches nothing on
the list is read by hand and counted as a false positive unless it is a
real flaw the list missed. Passive findings (headers, cookies and the
like) are listed but not scored.

## Results

Run on 6 December 2026 on Windows 11 with Docker Desktop 29.2, KRYPTON
from `main`.

| Target | Known flaws | Found | False positives | Requests in scan | Scan time |
| ------ | ----------- | ----- | --------------- | ---------------- | --------- |
| Juice Shop | 5 | 3 | 0 | 201 | 30 s |
| DVWA | 9 | 8 | 0 | 562 | 150 s |
| crAPI | 2 | 2 | 0 | 394 | 87 s |
| **All** | **16** | **13** | **0** | | |

### Juice Shop

| Known flaw | Where | Found by |
| ---------- | ----- | -------- |
| SQL injection in product search | `GET /rest/products/search` `q` | sql-injection-error (firm) |
| SQL injection in login | `POST /rest/user/login` `email` | sql-injection-error (firm) |
| Server-side request forgery in profile image URL | `POST /profile/image/url` `imageUrl` | ssrf (certain) |
| Open redirect with an allow-list bypass | `GET /redirect` `to` | missed |
| Template injection in the user name, shown on `/profile` | `POST /profile` `username` | missed |

The redirect only follows addresses that contain an allowed URL
somewhere in them; KRYPTON's probe does not try that bypass. The
template injection is stored: the name is evaluated when another page
shows it, and KRYPTON only reads the response to the probe itself.

### DVWA

| Known flaw | Where | Found by |
| ---------- | ----- | -------- |
| SQL injection | `GET /vulnerabilities/sqli/` `id` | sql-injection-error (firm) |
| Blind SQL injection | `GET /vulnerabilities/sqli_blind/` `id` | sql-injection-boolean (firm) |
| SQL injection in the brute force login | `GET /vulnerabilities/brute/` `username` | sql-injection-error (firm) |
| Reflected cross-site scripting | `GET /vulnerabilities/xss_r/` `name` | reflected-xss (firm) |
| DOM cross-site scripting | `GET /vulnerabilities/xss_d/` `default` | missed |
| Stored cross-site scripting, name | `POST /vulnerabilities/xss_s/` `txtName` | reflected-xss (firm) |
| Stored cross-site scripting, message | `POST /vulnerabilities/xss_s/` `mtxMessage` | reflected-xss (firm) |
| Local file inclusion | `GET /vulnerabilities/fi/` `page` | path-traversal (certain) |
| OS command injection | `POST /vulnerabilities/exec/` `ip` | command-injection (certain) |

The DOM cross-site scripting happens in the page's script, which
KRYPTON does not run. The guestbook shows new entries in the response to
the post, so its stored cross-site scripting is found as reflected.
Remote file inclusion is not on the list: this image has
`allow_url_include` off, so it is not there to find.

### crAPI

| Known flaw | Where | Found by |
| ---------- | ----- | -------- |
| Server-side request forgery in contact mechanic | `POST /workshop/api/merchant/contact_mechanic` `mechanic_api` | ssrf (certain) |
| SQL injection in apply coupon | `POST /workshop/api/shop/apply_coupon` `coupon_code` | sql-injection-error (tentative) |

The coupon endpoint answers a quote with a bare 500 page and no database
message, so the finding is tentative: one and three quotes break it, two
do not.

## What the benchmark changed

The first runs found 8 of the 16. Each miss was read to see whether it
was the scanner's fault, and these were fixed:

| Miss | Cause | Fix |
| ---- | ----- | ---- |
| Both Juice Shop SQL injections | SQLite's `SQLITE_ERROR`, and Sequelize stack traces, were not known database errors | More database error messages and driver traces |
| Juice Shop SSRF | The containers reach the callback server by a name this machine cannot use to poll it | A separate probe address in the callback settings |
| DVWA blind SQL injection | `id=1` looks like a number, so only `1 AND 1=2` was tried, but the query quotes it | Numbers get the quoted form as well |
| crAPI SQL injection | A quote gives a bare server error | The odd and even quote check, reported as tentative |

Also found and fixed: a failed login request sent as a role logged the
role in again each time, doubling the requests to login endpoints.

## Running it

Needs Docker, curl, Python 3 and bash (Git Bash on Windows).

```sh
cargo build --release -p krypton
KRYPTON=target/release/krypton bench/run.sh juice-shop
KRYPTON=target/release/krypton bench/run.sh dvwa
KRYPTON=target/release/krypton bench/run.sh crapi
```

Each run leaves its project, logs, `findings.json` and `score.md` in
`target/bench/<target>`. `KEEP=1` leaves the target running afterwards.
The callback server listens on port 18080 on all interfaces while a run
lasts; `OAST_PORT` changes it.

## Limits of this benchmark

- Three applications, sixteen flaws. It shows what works and what does
  not, not a rate to expect on other software.
- The lists are ours. They follow each project's own documentation of
  its flaws, limited to KRYPTON's classes; another reviewer could draw
  them differently.
- The browsing requests were written by the people who wrote KRYPTON's
  checks. They are the ordinary use of each page, with no attack in
  them, but they do decide which parameters the scanner sees.
- DVWA's login needs a token from the login page first, which a role's
  single login request cannot fetch, so the script logs in and gives the
  role the session cookie.
