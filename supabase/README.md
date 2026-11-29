# Supabase database

The active Supabase project has migration history:

- `20261129063754_initial_academic_schema`
- `20261129063808_rls_roles_and_access_policies`
- `20261129064119_grade_locks_audit_bootstrap_security`

The database was provisioned and verified against the active project. The hardening migration below is the canonical SQL for grade finalization locks, Admin-only unlock with mandatory reason, grade history, audit trail, bootstrap Admin, scoped appeal policies, and private authorization helpers.

## Bootstrap secret

Set `BOOTSTRAP_ADMIN_TOKEN` as a server-only Vercel environment variable. Seed the hash once in Supabase SQL editor:

```sql
insert into private.bootstrap_config(id, token_hash)
values (true, encode(extensions.digest('<same server token>', 'sha256'), 'hex'))
on conflict (id) do update set token_hash = excluded.token_hash;
```

Do not commit the token or expose it with a `NEXT_PUBLIC_` prefix. After the first Admin completes `/setup`, the database deletes the one-time bootstrap hash.
