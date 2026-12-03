---
name: add-migration
description: Add a SQLite schema migration to Voscus correctly - numbering, atomic header modes, table rebuilds for CHECK changes, new audit event types, and the upgrade test. Use whenever a change needs a new table, column, index, trigger or CHECK vocabulary.
---

# Add a migration

Shipped migrations in `src/voscus/db/migrations/` are **forward-only and never
edited** (a guardrail hook blocks it). Every change is a new file.

## 1. File

- Name: `NNN_short_snake_name.sql`, `NNN` = highest existing number + 1, zero-padded.
- First line declares the mode (`migration_runner.py` reads it):
  - `-- voscus:atomic` — additive change (new table, column, index). One
    `BEGIN IMMEDIATE`; any error rolls the whole file back.
  - `-- voscus:atomic:rebuild` — table recreate. Required to change an existing
    `CHECK` or other constraint. Newer SQLite (3.53+) can alter some in place, but
    don't rely on it: deployed runtimes may be older and unnamed constraints can't
    be dropped by name. Runs with foreign keys off and a `foreign_key_check`
    before commit. Name new constraints (`CONSTRAINT ck_<table>_<column>`).
- Then a comment block: what changes, why, and why the mode was chosen.

## 2. Rebuilds

Copy the shape of `028_audit_session_run_events.sql`: create `<table>_new` with the
full new definition, `INSERT INTO <table>_new SELECT ...` with an explicit column
list, drop the old table, rename, then recreate **every** index and trigger the old
table had (`grep -n "<table>" src/voscus/db/migrations/*.sql` to find them all).
Also recreate any view or other table's trigger that references it. Never rename
the old table first. If two branches picked the same number, renumber the unmerged one.
For `audit_log`, the append-only triggers from `002_audit_triggers.sql` and the
hash-chain columns must survive unchanged.

Prefer a lookup table over an inline `CHECK` for vocabularies likely to grow;
`escalations` had to be rebuilt twice (007, 018) for this reason.

## 3. New audit event type

All three, or verification fails:
1. widen the `audit_log.event_type` CHECK (rebuild migration);
2. add it to `_VALID_EVENT_TYPE` in `src/voscus/db/store.py`;
3. add its linkage rule to `AUDIT_LINKAGE` in `src/voscus/db/audit_linkage.py`.

Write it with `append_audit_event()` inside the same transaction as the state change.

## 4. Test: `tests/test_migration_NNN_<name>.py`

Follow `tests/test_migration_030_single_use_authorization.py`: copy shipped
migrations up to `NNN-1` into one temp dir and the new file into another, apply
the first, **seed real rows through the normal services**, apply the new one, then
assert: data preserved, new constraint enforced (insert a now-invalid row and
expect `sqlite3.IntegrityError`), indexes/triggers present, and re-applying is a
no-op. Also run `tests/test_db_schema.py` and `tests/test_audit_protocol_v2.py`.

## 5. Docs

Update `docs/database.md` with the new table/column/event and why.
