# TLS trust model (draft)

HTTPS interception is not implemented. This page states the rules it will
follow, so the design can be reviewed before code exists.

## What interception means

To read HTTPS traffic, the proxy terminates TLS from the client with a
certificate it generates for each host, then opens its own TLS connection
to the real server. The client only accepts the generated certificates if
it trusts a certificate authority (CA) that KRYPTON created. Trusting that
CA lets anyone holding its private key impersonate any site to that
client, so it is the most sensitive thing KRYPTON will ever create.

## Rules

1. **One CA per installation, generated locally.** Never shipped, never
   downloaded, never shared between users.
2. **The private key stays on disk with owner-only permissions.** It is
   never logged, exported with a project or exposed through MCP.
3. **Trust is a manual step.** KRYPTON writes the CA certificate to a file
   and explains how to trust it. It does not install it into system or
   browser stores on its own.
4. **Recommend a separate browser profile.** Trusting the CA in a browser
   profile used only for testing limits the damage if the key leaks.
5. **Short-lived leaf certificates**, generated on demand and kept in
   memory.
6. **Upstream verification stays on by default.** If the real server's
   certificate is invalid, the user is told, and continuing is a recorded,
   per-host decision.
7. **Easy to revoke.** A command regenerates the CA and prints how to
   remove the old one from trust stores.
8. **No interception for out-of-scope hosts unless asked.** Tunnels to
   hosts outside scope stay blind by default.

## Open questions

- Which hosts to always pass through untouched (certificate-pinned
  clients, update services).
- How to present the CA fingerprint so users can check what they trust.
