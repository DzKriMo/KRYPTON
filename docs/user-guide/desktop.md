# Desktop app

The desktop app is a window over the same engine the CLI and the MCP server
use. Anything it does is scope-checked and audited the same way, with the
actor recorded as `desktop`.

## What it has

| Page | What you can do |
| ---- | --------------- |
| Dashboard | Project counts; allow or stop MCP clients sending requests |
| Proxy | Start and stop the proxy, turn on HTTPS decryption, create the CA |
| Intercept | Hold matching requests, edit them, forward or drop them |
| Traffic | Live list of captured exchanges with filters; view request and response; replay; open in Repeater; WebSocket messages, and sending into a live connection |
| Site map | Endpoints by host and path with methods, status codes, parameters and raw URLs; scope per node; open the latest request in Repeater |
| Scope | Add and remove rules; check why a URL is in or out of scope, including redirects |
| Repeater | Tabs of raw requests saved in the project, collections, variables, send history and side by side diff |
| Intruder | Fill marked positions in a request from payload sets, run it as a job with limits, and sort and filter the results |
| Crawler | Crawl from in-scope URLs to fill the site map, as a job with limits |
| Roles | Users to send as, with headers, a session and a login request |
| Access control | Send captured requests again as each role and with no credentials, and compare |
| Findings | What the scanner found, with evidence, and your decision on each |
| Agent | Test plans and hypotheses from AI clients, for you to approve, reject or promote |
| Decoder | Run text through encode and decode steps and see each result |
| Comparer | Compare two texts as lines, bytes or JSON, with ignore rules |
| Match and replace | Rules that change proxied requests and responses |
| Audit log | Everything that changed the project or touched the network |

`Ctrl+1` to `Ctrl+9` switch to the first nine pages. `Ctrl+Enter` sends in Repeater and
forwards in Intercept.

## Intercepting requests

Turn intercept on and the proxy holds every request that matches the
rules (by default, everything in scope; you can narrow it by method and
URL text). Held requests queue on the left. The editor shows exactly what
the server will receive.

- **Forward** sends your edited version. With **Update Content-Length**
  ticked, the length is corrected to match an edited body; untick it when
  a mismatched length is the point of the test.
- **Forward unchanged** sends the original bytes.
- **Drop** answers the client with a 403 and sends nothing.

Tick **Responses too** to also hold the response to each request the
rules pick. Responses are held after any match-and-replace rules have
run, and are edited, forwarded and dropped the same way; dropping one
sends the client a 502 from KRYPTON. Responses without a length, or
larger than 8 MiB, pass through without being held.

Tick **WebSocket messages** to also hold messages on WebSocket
connections whose handshake URL the rules pick, in both directions.
Each message is held whole and shown as its payload; edit it and
**Forward**, send it as it was, or **Drop** it so it never arrives. Pings
and other control frames keep flowing. Binary messages can be forwarded
or dropped but not edited, and messages over 1 MiB pass through.

While intercept is on, new HTTPS connections use HTTP/1.1 even when the
site supports HTTP/2, so every held request can be edited as text.

A request nobody decides on is dropped after 5 minutes, so nothing is sent
without a decision. Turning intercept off forwards everything held,
unchanged. Edited exchanges keep the original request next to what was
sent, and every decision is in the audit log.

## Site map

The site map groups captured endpoints by origin and path. Each method
is a button; select one to see how often it was seen, its status codes
and content types, the names of the parameters it took (query, form,
JSON, multipart and cookie) and the raw URLs behind the template.
Segments that look like identifiers are folded together, so
`/users/1` and `/users/2` appear once as `/users/{n}`.

Hosts and directories say "out of scope" when nothing below them is in
scope and "mixed" when some of it is. Scope uses the current rules, so a
rule change shows up straight away. **Latest in Repeater** loads the most
recent request for the endpoint, credentials included, and is audited.

## Inspector

**Raw** and **Inspector** switch a message between its text and a
structured view: the start line, headers, query parameters, cookies,
Set-Cookie headers, form fields, a JSON body and any JWTs found anywhere
in the message, with their claims, issue and expiry times, and notes
such as an unsigned token. It is editable in Repeater and Intercept and
read-only in Traffic and for responses.

Editing a field changes only that part of the raw text: header order,
line endings and every other parameter stay exactly as they were. Query
and form values are shown decoded and encoded again when you change them.
With **Update Content-Length** ticked, body edits correct the length. A
JSON body is edited as text and applied when it is valid JSON. Token
signatures are never checked.

## Match and replace

Rules change traffic as it passes through the proxy, in the order listed.
Each rule applies to requests or responses and sets a header, removes
one, or replaces text in the head or the body, either literally or with
a regular expression (`$1` refers to a group). Rules apply to in-scope
hosts unless you tick **Apply to out-of-scope hosts too**, and can be
switched off without deleting them.

In Traffic, a changed exchange lists the rules that applied and shows the
request and response both as they were and as they were sent. Body rules
skip compressed responses, responses without a length and bodies over
8 MiB, and say so. While any rule is on, intercepted HTTPS uses HTTP/1.1.

The Proxy page also sets an **upstream proxy** (HTTP or SOCKS5, with an
optional user and password) for all traffic, and an optional login that
clients must use to connect to the proxy.

## Decoder and Comparer

The Decoder runs the input through steps from top to bottom: URL,
Base64, Base64URL, hex, HTML entities, Unicode escapes, gzip, deflate or
JWT, each encoded or decoded. Each step shows its output. A step that
fails stops the chain and says why; a step that only worked by ignoring
whitespace, adding padding or keeping something malformed says so in
yellow. Binary output is shown as hex and passed on unchanged.
**Use as input** starts again from a step's output. JWT decoding gives
the header, claims and signature as JSON; encoding that JSON again keeps
the signature as it was, which will not match changed claims.

The Comparer compares two texts. Paste them, or load the request or
response of an exchange by id. **Text lines** can ignore case, whitespace
and anything matching regular expressions, one per line. **Bytes**
compares hex dumps. **JSON structure** lists added, removed and changed
paths, can compare only keys and types, and can skip paths such as
`$.meta` or `$.items[*].updated_at`. Lines are always shown as written.

## Repeater

Each tab holds a target and a raw request and is saved in the project as
you type. Double-click a tab to rename it. A request sent here from
Traffic or the site map opens in a new tab.

Pick a collection in the editor toolbar to keep a tab after closing it;
closing a tab that is in no collection deletes it. **Collections** lists
every collection and its tabs, and opens closed ones again. Deleting a
collection deletes its closed tabs and leaves open ones open.

**Variables** holds values such as tokens. With the tab's Variables box
ticked, every `{{name}}` with a defined name is replaced in the target and
request when you send. Anything else in double braces, such as `{{7*7}}`,
is sent exactly as typed. The audit log records when a variable changes,
by name only.

The response side lists every send from the tab. **Compare** puts two of
them side by side, responses or requests, with removed lines on the left
and added ones on the right. Credential headers are redacted on both
sides unless you press **Reveal**, which is audited.

## Intruder

Put the request in the template and mark each position with a pair of
`§`; **Add §** wraps the selected text. **Send to Intruder** in Traffic
fills the target and template from a captured request. The text between
the markers is the position's value when another position is being tried.

- **Sniper** takes one payload set and tries each position in turn.
- **Battering ram** puts the same payload in every position.
- **Pitchfork** takes one set per position and moves through them
  together, stopping at the end of the shortest.
- **Cluster bomb** tries every combination of one set per position.

Each set is a list or a number range. Processors change every payload in
this order: prefix, suffix, find and replace, then Decoder steps such as
`url-encode`. Unless **Raw** is ticked, line endings in the head become
CRLF and `Content-Length` is updated to fit the body.

Grep terms flag responses containing them, ignoring case. Extract rules
are regular expressions; the first group of the first match is kept.

The rate, the number of requests at once and the request limit are
capped by the engine at 50 per second, 20 and 100,000. Attacks run in the
background: pause, resume or cancel them from the list, or from the CLI
with `krypton jobs`. Click a column heading to sort the results and a row
to see its request and response. **Load settings** fills the form with an
earlier attack's settings to run it again.

## Crawler

Give one or more URLs to start from; each must be in scope. The crawler
reads every response for links, `GET` forms, paths in scripts, redirects,
robots.txt and sitemap entries and OpenAPI documents, and requests each
new in-scope URL once, up to the depth you set. It never submits forms
that post. Everything it requests lands in Traffic and the site map.

Headers go with every request; use them for a session cookie or token.
URLs matching an exclude pattern are skipped, and the default skips
logout links. **Well-known files** asks each origin for robots.txt,
sitemap.xml and common OpenAPI paths. **GraphQL introspection** sends one
read-only query to each path ending in `/graphql`.

## Roles

A role is one user of the application you are testing. Give it headers
for every request, a login request, and values to keep from responses.
**Use as login** takes a captured login request from history; put the
password back as `{{password}}` and keep it in a project variable.

Pick a role in a Repeater tab, in Intruder or in the crawler to send as
it. The role's headers replace any of the same name, its cookies are
added to the request, and `{{name}}` is replaced with its values. Cookies
the application sets, and values matched by the role's rules (a token in a
header, a CSRF field in a form), are kept for the next request.

A role with a login request logs in before its first send. When a
response has one of the role's relogin statuses (401 unless you change
it), or matches its relogin pattern, the role logs in again and the
request is sent once more. **Clear session** forgets cookies and values.
Their contents are hidden until you press **Reveal**, which is audited.

## Access control

**Find requests** lists in-scope requests from history, one per method
and URL, filtered by host and URL. Tick the ones to test and the roles to
send them as; **no credentials** also sends each with no session at all.
The original request's cookies, `Authorization` and similar headers are
removed before each send, and the role's own are added.

Only GET, HEAD and OPTIONS requests are sent unless you tick **Methods
that change data**, since sending a POST or DELETE again as someone else
can change things.

The results show one row per request and a column per role. **same as
original** (in red) means that role got the response the original user
got; check whether it should have. **denied** means a 401, a 403 or a
redirect to a login page.

## Agent

AI clients connected over MCP cannot crawl or scan by themselves. They
propose **test plans**: the exact jobs, their reason and a budget.
Select a plan to see every step in full, then **Approve** or **Reject**
it. An approved plan's steps run when the client starts them, one at a
time, until the budget is spent or the approval ends.

**Hypotheses** are what a client suspects, marked unverified. Check one
yourself, with its evidence exchanges, then pick a severity and choose
**I checked it: make it a finding** to record it as a confirmed finding.

## Crawling with a browser

**Crawl with a browser** on the Crawler page opens the seeds in a
headless Chrome or Edge from this machine, follows in-scope links, and
waits on each page for its scripts. Everything the pages request goes
through KRYPTON and lands in history and the site map; requests to hosts
out of scope are blocked before they leave the browser, and the result
lists them. HTTPS is recorded only when a CA exists.

## Findings

Passive checks read every in-scope exchange as it is captured or sent and
never send anything. What they see becomes findings: one per issue and
place, most severe first, with how often it was seen. Issues that belong
to a whole host, such as a missing header, are listed once for the host.

Each finding has a severity, a confidence (tentative, firm or certain),
a description, a fix, evidence from the exchanges that show it, and steps
to reproduce. Click an exchange in the evidence to open it in Traffic.
Mark each finding confirmed, false positive or fixed; a fixed finding
that shows up again opens again. **Scan history** runs the checks over
traffic recorded before.

**Active scan** tests the parameters of in-scope requests from history,
filtered by host and URL, for reflected cross-site scripting, SQL
injection, path traversal, open redirects, template injection and
command injection. Each check reports only what meets its standard in
ADR 0019, usually by sending a second probe that must behave as
predicted. Only GET, HEAD and OPTIONS requests are tested unless you tick
**Methods that change data**. Pick a role to scan logged-in pages.

**Report** saves the findings shown by the severity and status filters
(open and confirmed when no status is picked) as HTML, Markdown or
JSON. Credentials and secrets are redacted. Tick **Messages** to embed
the requests and responses behind the evidence.

**Plugins** on the Dashboard adds passive checks written as
WebAssembly modules (see `docs/plugins.md`). Enter a plugin folder and
choose **Check** to see what it is and what it asks to see; **Grant and
install** installs it with those permissions. Plugins run on in-scope
traffic as it is captured and can be turned off or removed here.

To bring in a teammate's work, enter the folder of their export under
**Export** and choose **Merge**. Their traffic, findings and hypotheses
join yours; where you both decided a finding differently, yours stays
and the conflict is listed. Tick **Add their scope** only if you mean to
test the hosts their scope adds. See `docs/teams.md`.

**History** on the Dashboard sets how long traffic is kept: older than
some days, out-of-scope traffic sooner, or at most some number of
exchanges. Saving shows what applying it would remove; **Remove now**
applies it, and a running proxy applies it every hour. Evidence of
findings and hypotheses, and Repeater sends, are always kept.

To hand over a whole project, use **Export** on the Dashboard: give a
new folder, and scope, traffic, findings and hypotheses are written
there as JSON files, redacted. `krypton project import` reads them back.

**Callbacks** points the project at a callback server you run with
`krypton oast serve` (ADR 0020): its address, its token and, if its DNS
listener serves a domain, that domain. With one set, scans also test for
blind server-side request forgery and blind command injection, which
only show when the target contacts the server. A scan waits a few
seconds after its last probe and asks the server what it heard;
**Check callbacks** asks again later. The token is never shown again
once saved; leave the field blank when changing the other settings.

## WebSockets

Select a handshake (status 101) in Traffic to see its messages under the
response, oldest first, with direction, kind and size. The list refreshes
while the connection is open.

While the connection is open through the running proxy and its handshake
is in scope, a box under the messages sends your own message to the
server, as if the client had sent it. Tick **Binary frame** to send it as
binary. Sent messages are marked as sent from KRYPTON and written to the
audit log.

To record `ws://` traffic from a browser, turn on HTTPS decryption:
browsers send it through `CONNECT` tunnels, which the proxy only looks
inside when it decrypts that host.

## Other details

Captured content is always shown as text. The app never renders a
response as a web page, because that content comes from the application
under test.

Credential headers are redacted in the traffic view. **Reveal** and
**Edit in Repeater** load the real values, and both are written to the
audit log.

The desktop app only listens on loopback addresses. To expose the proxy to
other machines, use the CLI with `--allow-remote`.

## Updates

Builds from releases made with an updater key show **Check for updates**
on the Dashboard. Nothing is checked or installed until you press it. An
update is installed only if its signature matches the key built into the
app, and the app restarts afterwards. Builds without a key, such as your
own, say so and point to the releases page.

## Requirements

- Rust 1.85 or newer and Node.js 20 or newer.
- Windows: the WebView2 runtime (included with Windows 10 and 11).
- macOS: nothing extra.
- Linux: WebKitGTK 4.1 and friends, for example on Debian or Ubuntu:

  ```sh
  sudo apt-get install libwebkit2gtk-4.1-dev libxdo-dev libssl-dev \
    libayatana-appindicator3-dev librsvg2-dev
  ```

## Running from source

Install the front end's dependencies once:

```sh
cd frontend
npm ci
```

For development, run the Vite dev server and the app side by side:

```sh
# terminal 1
cd frontend
npm run dev

# terminal 2
cd apps/desktop
cargo run
```

Debug builds load the window from the dev server, so front end changes show
up on reload.

## Release build

```sh
cd frontend
npm run build
cd ../apps/desktop
cargo build --release --features custom-protocol
```

The `custom-protocol` feature embeds `frontend/dist` in the binary, so the
result runs on its own. The binary is `apps/desktop/target/release/krypton-desktop`.

Installers (MSI, DMG, AppImage) are not set up yet.
