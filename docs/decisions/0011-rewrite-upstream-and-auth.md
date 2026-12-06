# 0011: Match-and-replace, upstream proxies and listener authentication

Status: Accepted

## Context

Testing often needs the same change on every request (a header, a token)
or on every response (removing a security header, flipping a flag the
client trusts). Corporate networks and some engagements also require
traffic to leave through another proxy, and a proxy listening beyond
loopback should not be usable by anyone who can reach it.

## Decision

1. **Rules belong to the project and apply in order.** A rule targets
   requests or responses and does one thing: replace in the head, replace
   in the body, set a header or remove a header. Patterns are literal
   text unless marked as regular expressions, which may use `$1` groups.
   Rules apply to in-scope URLs unless a rule is marked for all hosts.
   Changing rules is audited; MCP clients cannot change them.
2. **The proxy buffers only what rules need.** The proxy asks the
   application what the rules for a URL need to see. Head rules need only
   the head, and the body streams as before. Body rules need the whole
   body, which is read into memory only when it is framed by length or by
   chunks, is not compressed and is at most 8 MiB; otherwise only head
   rules apply and the exchange says why. A chunked body that rules see
   is joined and sent with a `Content-Length`. When a body rule changes
   the body, `Content-Length` follows it.
3. **History shows both sides.** An exchange changed by rules keeps the
   request as the client sent it and the response as the server sent it,
   next to what was forwarded, and lists the rules that changed something.
4. **While any rule is enabled, intercepted HTTPS stays on HTTP/1.1,**
   where rules apply, as it does while requests are being held. Rules do
   not apply to Repeater sends, which are already exactly what the person
   wrote.
5. **One upstream proxy per project, used for everything.** HTTP proxies
   are reached with `CONNECT` for both plain and TLS targets; SOCKS5 with
   optional username and password, sending the target name so the
   upstream resolves it. The proxy, the Repeater and MCP sends all use it.
   Its password is stored in the project like other settings and never
   written to the audit log or shown again.
6. **The listener can require Basic credentials.** The password is
   compared in constant time, and the `Proxy-Authorization` header is
   removed before forwarding and recording. On the command line, a
   listener reachable from other machines requires credentials unless
   `--no-auth` is given.

## Consequences

- Rules that need bodies cost memory for matching responses, bounded at
  8 MiB each.
- Compressed responses are only rewritten in their head. Decompressing to
  rewrite would change more than the rule asked for.
- Credentials for the listener are not stored; they are given each time
  the proxy starts.
