# Scanner benchmark

How well KRYPTON's scanner finds known flaws in four deliberately
vulnerable applications, and what it reports that is not there. The
method and the scripts are here so anyone can run it again and check the
numbers.

## Targets

| Target | Version | What it is |
| ------ | ------- | ---------- |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | `bkimminich/juice-shop:latest`, digest `sha256:bf5cb003...148f` | A single-page shop on Node.js and SQLite |
| [DVWA](https://github.com/digininja/DVWA) 1.10 | `vulnerables/web-dvwa:latest`, digest `sha256:dae203fe...daa7` | PHP and MariaDB pages, security level "low" |
| [crAPI](https://github.com/OWASP/crAPI) | compose file at commit `700f03d1`, images `latest` | A REST API of several services on PostgreSQL and MongoDB |
| [Invicti REST API](http://rest.vulnweb.com/) | the public instance at `rest.vulnweb.com` | A PHP and MySQL REST API kept online by Invicti for testing scanners |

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
| Invicti REST API | 7 | 7 | 0 | 723 | 666 s |
| **All** | **23** | **20** | **0** | | |

The Invicti REST API is on the internet, not in Docker, so it is run at
5 requests a second with no callback server, which it cannot reach. Its
row is from 11 December 2026, after stored values were added to the
scanner; the site answered slowly that day, about 3 seconds a request,
which is most of the scan time. The other three were last run on 7
December, before that change.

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

### Invicti REST API

| Known flaw | Where | Found by |
| ---------- | ----- | -------- |
| SQL injection in the user name | `GET /basic_authentication/api/users/pgorczany` `segment 4` | sql-injection-error, sql-injection-boolean (firm) |
| Cross-site scripting in the post id | `GET /basic_authentication/api/posts/{n}` `segment 4` | reflected-xss (firm) |
| Cross-site scripting in the comment id | `GET /basic_authentication/api/comments/{n}` `segment 4` | reflected-xss (firm) |
| Cross-site scripting in the user name of a user's posts | `GET /basic_authentication/api/users/pgorczany/posts` `segment 4` | reflected-xss (firm) |
| Stored cross-site scripting in a post's title | `POST /basic_authentication/api/posts` `title` | stored-xss (firm) |
| Stored cross-site scripting in a post's content | `POST /basic_authentication/api/posts` `content` | stored-xss (firm) |
| Stored cross-site scripting in a comment | `POST /basic_authentication/api/comments` `comment` | stored-xss (firm) |

Four of the flaws are in the path. The API answers JSON with
`Content-Type: text/html` and copies the path segment into it unencoded,
so `/posts/a<x>` gives a page a browser will render. The fourth was not
on our first list; KRYPTON found it and it was checked by hand.

The other three are stored: a post's title and content, and a
comment, sent as JSON, are kept and shown unencoded in the lists of
posts and comments, which are served as `text/html`. A victim only has
to open the list. KRYPTON found these once it looked for stored values;
they were checked by hand and added to the list.

The same API also copies JSON request bodies into its answers as HTML.
A page on another site cannot send a JSON body without a CORS preflight,
which this API does not allow, so these are reported as the low
`json-as-html` finding, not as cross-site scripting.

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

The Invicti REST API's first run found none of its flaws and reported
three it should not have:

| Problem | Cause | Fix |
| ------- | ----- | --- |
| No flaw found | Path segments were not tested | Up to three path segments per request are insertion points, placeholders such as `{n}` first |
| Three reflected cross-site scripting reports in JSON bodies | A JSON body cannot be sent from another site without a preflight | Reported as the low `json-as-html` finding instead |
| A false SQL injection in `user_id`, seen when DNS failed for a few minutes | The probe with two quotes failed, and its empty answer read as the error going away | Probes that fail or come back empty are not evidence, and a request that cannot connect is tried once more after two seconds |

## Running it

Needs Docker, curl, Python 3 and bash (Git Bash on Windows).

```sh
cargo build --release -p krypton
KRYPTON=target/release/krypton bench/run.sh juice-shop
KRYPTON=target/release/krypton bench/run.sh dvwa
KRYPTON=target/release/krypton bench/run.sh crapi
KRYPTON=target/release/krypton bench/run.sh vulnweb-rest
```

Each run leaves its project, logs, `findings.json` and `score.md` in
`target/bench/<target>`. `KEEP=1` leaves the target running afterwards.
The callback server listens on port 18080 on all interfaces while a run
lasts; `OAST_PORT` changes it.

## Limits of this benchmark

- Four applications, twenty-three flaws. It shows what works and what does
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
- The Invicti REST API is shared and online, so others' test data can
  change its answers between runs, and the network between here and it
  is part of the result. Its sibling sites `testphp.vulnweb.com` and
  `testhtml5.vulnweb.com` did not answer from this network on the day of
  the run, so they are not included.
