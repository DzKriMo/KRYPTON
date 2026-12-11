"""Scores KRYPTON's active findings against a list of known flaws.

Usage: python score.py expected.json findings.json

expected.json lists the flaws a scanner of KRYPTON's checks could find in
the target, each with a class, a location (METHOD /path, as KRYPTON writes
it) and a parameter. findings.json is the output of
`krypton findings list --json`.

A known flaw is found when a finding of the same class has the same
location and parameter. Active findings that match nothing are printed
for a person to judge; they are not counted as false positives until
someone has checked them.
"""

import json
import sys

CLASSES = {
    "reflected-xss": "xss",
    "sql-injection-error": "sqli",
    "sql-injection-boolean": "sqli",
    "sql-injection-time": "sqli",
    "stored-xss": "xss",
    "dom-xss": "xss",
    "stored-template-injection": "ssti",
    "path-traversal": "traversal",
    "open-redirect": "redirect",
    "template-injection": "ssti",
    "command-injection": "cmdi",
    "command-injection-blind": "cmdi",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "jwt-signature": "jwt",
    "host-header-injection": "host",
    "web-cache-poisoning": "cache",
    "oauth-redirect-uri": "redirect",
    "request-smuggling": "smuggling",
}


def parameter(finding):
    detail = finding.get("detail", "")
    return detail.split(":", 1)[1] if ":" in detail else detail


def main(expected_path, findings_path):
    with open(expected_path, encoding="utf-8") as f:
        expected = json.load(f)
    with open(findings_path, encoding="utf-8") as f:
        findings = json.load(f)

    active = [f for f in findings if f["check"] in CLASSES]
    passive = [f for f in findings if f["check"] not in CLASSES]
    used = set()

    print(f"## {expected['app']}\n")
    print("| Known flaw | Class | Where | Found by |")
    print("| ---------- | ----- | ----- | -------- |")
    found = 0
    for flaw in expected["flaws"]:
        hits = [
            f
            for f in active
            if CLASSES[f["check"]] == flaw["class"]
            and f["location"] == flaw["location"]
            and parameter(f) == flaw["parameter"]
        ]
        for hit in hits:
            used.add(hit["id"])
        by = ", ".join(sorted({f"{h['check']} ({h['confidence']})" for h in hits}))
        found += bool(hits)
        where = f"`{flaw['location']}` `{flaw['parameter']}`"
        print(f"| {flaw['name']} | {flaw['class']} | {where} | {by or 'missed'} |")
    total = len(expected["flaws"])
    print(f"\nFound {found} of {total} known flaws.\n")

    others = [f for f in active if f["id"] not in used]
    if others:
        print("Active findings not on the list (judged by hand below):\n")
        for f in others:
            print(
                f"- `{f['check']}` {f['confidence']} at `{f['location']}` "
                f"`{parameter(f)}`"
            )
        print()

    counts = {}
    for f in passive:
        counts[f["check"]] = counts.get(f["check"], 0) + 1
    if counts:
        listed = ", ".join(f"{k} ({v})" for k, v in sorted(counts.items()))
        print(f"Passive findings: {listed}.\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
