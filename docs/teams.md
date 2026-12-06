# Working as a team

Each tester keeps their own project. Work moves between them as
exports, which are redacted, and each person merges what others send.

```sh
# Ann exports her work.
krypton project export ~/share/shop-ann-2026-12-07

# Bob starts from it, or merges it into the project he already has.
krypton project import ~/share/shop-ann-2026-12-07 ~/projects/shop
krypton project merge ~/share/shop-ann-2026-12-07

# Later, Ann merges what Bob found.
krypton project merge ~/share/shop-bob-2026-12-08
```

What a merge does:

- **Traffic** they captured is added; exchanges already here are skipped,
  so merging a newer export from the same person adds only what is new.
- **Findings** are matched by check, host, place and parameter. New ones
  are added. If yours is still open and they decided it (confirmed,
  false positive, fixed), their decision is taken. If you both decided
  differently, yours stays and the merge lists the conflict.
- **Hypotheses** are added, or updated if theirs is newer.
- **Scope** is not changed. Their rules that you lack are listed; add
  them with `--with-scope` if you mean to test those hosts too.

On the desktop, the Export section of the Dashboard has a field for
their export folder and a **Merge** button.

Exports leave out roles, variables, match-and-replace rules, the
callback token and the audit log, and credentials in traffic are
redacted. Each person logs in with their own roles. See ADR 0028.
