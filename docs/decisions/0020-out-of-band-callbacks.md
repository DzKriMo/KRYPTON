# 0020: Out-of-band callbacks

Status: Accepted

## Context

Some flaws change nothing in the response. A server that fetches a URL
from a parameter (server-side request forgery) or runs a command whose
output is thrown away (blind command injection) answers the same way
whether the probe worked or not. The only reliable sign is the server
reaching out somewhere: a DNS lookup or an HTTP request to an address the
probe named.

Public services exist for catching these, but they see every id and every
request the target makes, and some clients cannot send test data to a
third party. So KRYPTON ships its own server, which anyone can run on a
host they control.

## Decision

1. **The callback server is part of KRYPTON**: `krypton oast serve` (the
   `krypton-oast` crate). It needs no project. It listens for HTTP and,
   if asked, for DNS on UDP. Any request or lookup with an id in it is
   recorded in memory, up to 10,000 records, oldest dropped first.
2. **Ids are `kr` followed by 20 hex digits**, random per probe. They are
   found anywhere in a DNS name or an HTTP request head, in any case, so
   they survive being lowercased by resolvers.
3. **Polling needs a token.** `GET /interactions?since=N` with
   `Authorization: Bearer <token>` returns records after sequence number
   `N`, 500 at a time. Without the token the server answers 401; anyone
   can make records, nobody else can read them. Tokens are at least 16
   characters, and compared in constant time.
4. **DNS needs a delegated domain.** For lookups to reach the server, the
   callback domain's NS record must name the server's host. A questions
   get the address given with `--answer`, so a probe's HTTP request
   follows its lookup to the same server. Without a domain, probes use
   the server's HTTP address with the id in the path, and only HTTP is
   heard.
5. **A project points at one server** (`krypton oast set`, or the desktop
   Findings page): its address, token, optional domain, and how long a
   scan waits for callbacks after its last probe (10 seconds by default,
   at most 300). If the target reaches the server by another name than
   KRYPTON does (a container reaching its host, a server behind NAT), a
   separate probe address can be given. The token is stored in the project and never shown in
   full again. MCP clients cannot read, change or poll it.
6. **Two blind checks use it**, only when a server is set:

   | Check | Probe | Reported when | Confidence |
   | ----- | ----- | ------------- | ---------- |
   | `ssrf` | The parameter set to the callback URL, for parameters whose name or value looks like a URL, a host or a file (a remote file inclusion fetches too). | The server hears the probe's id. | certain for an HTTP request, firm for a DNS lookup alone |
   | `command-injection-blind` | `nslookup` and `curl` of the callback address, after `;`, `\|`, `&&`, a newline, or inside `$( )` and backticks. | The server hears the probe's id. | certain for an HTTP request, firm for a DNS lookup alone |

   A lookup alone is firm rather than certain because something other
   than the application, such as a link checker, may have resolved the
   name without fetching it.
7. **Probes are kept in the project** with the finding they would prove.
   Each id is unique to one probe, so a callback names the request, the
   parameter and the payload that caused it. A scan waits its set time
   after the last probe and polls once. Callbacks that arrive later are
   picked up by the next poll (`krypton oast poll`, or **Check
   callbacks** on the Findings page). The poll cursor is kept per
   project, so each interaction is read once.
8. **Evidence is the probe request and the interaction**: the request
   head the server received, or the name looked up, with the address it
   came from and when.

## Consequences

- Blind flaws with an outbound path are found with a proof that a person
  can check on their own server.
- The server is plain HTTP. For HTTPS, put a TLS-terminating proxy in
  front of it; the poll then goes over HTTPS.
- Records are lost when the server stops, so callbacks that arrive while
  it is down are not seen. Probes stay in the project, so a later poll
  still matches anything the server heard.
- A target that cannot reach the internet cannot reach a public server.
  Run the server on a host the target can reach.
- Time-based checks and blind SQL injection through database functions
  (which differ per database) are not done yet.
