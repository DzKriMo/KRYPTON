# TLS trust model

HTTPS interception is implemented in `crates/tls` and `crates/proxy`. This
page states the rules it follows and how each one is met.

## What interception means

To read HTTPS traffic, the proxy terminates TLS from the client with a
certificate it generates for each host, then opens its own TLS connection
to the real server. The client only accepts the generated certificates if
it trusts a certificate authority (CA) that KRYPTON created. Trusting that
CA lets anyone holding its private key impersonate any site to that
client, so it is the most sensitive thing KRYPTON creates.

## Rules and how they are met

1. **One CA per installation, generated locally.** `krypton ca init`
   creates it on the user's machine. It is never shipped, downloaded or
   shared. It lives outside projects, in the user's local data directory
   (or `--ca-dir` / `KRYPTON_CA_DIR`).
2. **The private key stays on disk with owner-only permissions.** On Unix
   the key file is created with mode 0600. On Windows it inherits the
   permissions of the user's profile directory. The key is never logged,
   never part of a project and never reachable through MCP.
3. **Trust is a manual step.** KRYPTON writes the certificate to a file and
   prints how to trust it. It never edits system or browser trust stores.
4. **Recommend a separate browser profile.** The CLI says so every time it
   shows the CA.
5. **Short-lived leaf certificates.** Host certificates are valid for 7
   days, generated on demand, kept only in memory and reused for at most
   a day. The CA itself is valid for 2 years and may only sign end-entity
   certificates (path length 0).
6. **Upstream verification stays on.** Real servers are verified against
   the Mozilla root store. A server that fails verification gets a 502
   and the failure is recorded. There is no switch to turn verification
   off yet; when there is one, it will be per host and audited.
7. **Easy to revoke.** `krypton ca regenerate` replaces the CA and prints
   the fingerprint of the old one so it can be found and removed.
8. **No interception for out-of-scope hosts unless asked.**
   `--intercept-https` only decrypts tunnels to hosts where some include
   rule could match. Everything else gets a blind tunnel. Decrypting every
   host needs `--intercept-out-of-scope` as well. Whether a proxy run
   intercepts, and with which CA fingerprint, is in the audit log.

## Protocol details

- The client is offered HTTP/2 only after the real server has agreed to
  it; otherwise both sides use HTTP/1.1. The server is always contacted
  with the same certificate checks either way.
- The certificate is chosen from the client's SNI, or the CONNECT host
  when the client sends none (normal for IP addresses). The real server is
  verified under the same name.
- Cryptography comes from rustls with the aws-lc-rs provider, which
  includes post-quantum key exchange.

## Client notes

- Windows `curl` uses schannel, which rejects certificates whose
  revocation status it cannot check. A local CA has no revocation service,
  so use `--ssl-revoke-best-effort` (or `--ssl-no-revoke`) when testing
  with it.
- Clients that pin certificates will refuse intercepted connections.
  Leave those hosts out of scope so they stay blind.

## Open questions

- A list of hosts that always pass through untouched (pinned clients,
  update services), independent of scope.
- A per-host, audited override for upstream servers with invalid
  certificates, for testing internal systems.
