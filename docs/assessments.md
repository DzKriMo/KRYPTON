# Assessments as code

An assessment file says what to test. `krypton assess run` runs it
headless into a new project and compares the findings with an earlier
run, which is what a CI job needs. See ADR 0023 for the reasoning.

## A file

```toml
name = "shop"
roles = ["roles/user.json"]           # role files, as `krypton roles set` reads

[scope]
include = [{ host = "staging.shop.example", scheme = "https" }]
exclude = [{ host = "staging.shop.example", path = "/admin/delete" }]

[variables]
password = "env:SHOP_PASSWORD"         # read from the environment

[crawl]
seeds = ["https://staging.shop.example/"]
depth = 3
role = "user"

[[requests]]                           # raw requests a person would send
target = "https://staging.shop.example"
files = ["requests"]                   # a folder: its .http files, by name
role = "user"

[scan]
checks = []                            # every check
include_unsafe = false                 # GET, HEAD and OPTIONS only
role = "user"

[callbacks]                            # optional, for blind checks
server = "https://oast.example.com"
token_env = "KRYPTON_OAST_TOKEN"
domain = "oast.example.com"

[limits]
requests_per_second = 10
concurrency = 4
max_requests = 20000

[fail]
on = "high"                            # new findings at this severity and up
confidence = "firm"                    # and this confidence and up
ignore = [
  { check = "missing-csp", reason = "accepted until the redesign, SEC-12" },
  { check = "version-disclosure", location = "GET /health", reason = "public anyway" },
]
```

Scope rules take exactly one of `host`, `domain` or `ip`, and optionally
`scheme`, `port` and `path`. Paths in the file are relative to it.
`bench/juice-shop/assessment.toml` is a working example.

## Running it

```sh
krypton assess run shop.toml -o result.json
krypton assess run shop.toml --baseline last/result.json -o result.json --summary summary.md
krypton assess diff last/result.json result.json
```

| Exit code | Meaning |
| --------- | ------- |
| 0 | Passed: no new finding at or above the fail level |
| 1 | Failed: new findings at or above the fail level |
| 2 | Could not run: a bad file, a missing secret, an unreachable target |

## In GitHub Actions

```yaml
name: security
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 3 * * *"

jobs:
  assess:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Start the application
        run: docker compose -f deploy/test.yml up -d --wait
      - name: Install KRYPTON
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh release download --repo DzKriMo/KRYPTON --pattern 'krypton-*-x86_64-unknown-linux-gnu.tar.gz' --pattern SHA256SUMS
          sha256sum --check --ignore-missing SHA256SUMS
          tar xzf krypton-*-x86_64-unknown-linux-gnu.tar.gz
          sudo install -m 755 "$(find . -name krypton -type f | head -n 1)" /usr/local/bin/krypton
      - name: Get the last result
        uses: dawidd6/action-download-artifact@v6
        with:
          name: krypton-result
          if_no_artifact_found: ignore
      - name: Assess
        env:
          SHOP_PASSWORD: ${{ secrets.SHOP_PASSWORD }}
        run: |
          baseline=""
          [ -f result.json ] && mv result.json last.json && baseline="--baseline last.json"
          krypton assess run security/shop.toml $baseline -o result.json --summary "$GITHUB_STEP_SUMMARY"
      - name: Keep the result
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: krypton-result
          path: result.json
```

The download is checked against `SHA256SUMS`; `docs/releasing.md`
shows how to verify the build attestation too. The steps around KRYPTON
are only an example.
