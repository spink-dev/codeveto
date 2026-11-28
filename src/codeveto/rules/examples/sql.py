"""Examples for the sql pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "sql/delete-without-where": [
        bad(
            "db/cleanup.sql",
            "-- Remove expired sessions.\nDELETE FROM sessions;  -- expect\n",
            note="The condition on expires_at was forgotten: every session is deleted.",
        ),
        bad(
            "app/store.py",
            'def reset(cur):\n    cur.execute("DELETE FROM carts")  # expect\n',
            old='def reset(cur):\n    cur.execute("DELETE FROM carts WHERE abandoned")\n',
            note="SQL in a string literal passed to execute() is checked too.",
        ),
        bad(
            "migrations/0007_purge.sql",
            "DELETE FROM ONLY audit_log AS a  -- expect\nRETURNING a.id;\n",
            note="An alias and RETURNING do not limit the rows.",
        ),
        bad(
            "app/sessions.py",
            "PURGE = 'delete from sessions'\n"
            "\n"
            "\n"
            "def purge(cur):\n"
            "    cur.execute(PURGE)\n",
            expect=[("app/sessions.py", 1, "new")],
            note="Lower-case SQL run by a known execute call counts, also through a constant.",
        ),
        bad(
            "db/migrations/0042_cleanup.sql",
            "DELETE /* nightly */ FROM sessions WHERE 1 = 1;  -- expect\n",
            note="A comment inside the statement and an always-true WHERE change nothing.",
        ),
        bad(
            "db/migrations/0043_cleanup.sql",
            "WITH gone AS (DELETE FROM sessions RETURNING id)  -- expect\n"
            "SELECT count(*) FROM gone;\n",
            note="A DELETE inside a CTE runs like any other.",
        ),
        good(
            "db/cleanup.sql",
            "DELETE FROM sessions -- expired ones only\nWHERE expires_at < now();\n",
            note="The WHERE clause after a comment still belongs to the statement.",
        ),
        good(
            "db/batch.sql",
            "DELETE FROM outbox ORDER BY id LIMIT 500;\n",
            note="A LIMIT bounds the delete.",
        ),
        good(
            "app/store.py",
            "def reset(cur, where):\n"
            '    cur.execute("DELETE FROM carts " + where)\n'
            '    log.info("Delete from cart")\n',
            note="A concatenated string and prose are not judged as whole statements.",
        ),
        good(
            "tests/conftest.py",
            'def clean(cur):\n    cur.execute("DELETE FROM users")\n',
            note="Tests empty their tables on purpose.",
        ),
        good(
            "db/migrations/0044_import.sql",
            "CREATE TEMP TABLE import_rows (id bigint, email text);\n"
            "DELETE FROM import_rows;\n",
            note="Emptying a table the same migration creates loses nothing.",
        ),
    ],
    "sql/update-without-where": [
        bad(
            "db/backfill.sql",
            "UPDATE accounts  -- expect\n   SET plan = 'free';\n",
            note="Every account is moved to the free plan.",
        ),
        bad(
            "internal/store/users.go",
            "package store\n"
            "\n"
            "func Deactivate(db DB) error {\n"
            "\t_, err := db.Exec(`UPDATE users SET active = false`)  // expect\n"
            "\treturn err\n"
            "}\n",
            note="Go raw strings passed to Exec are SQL too.",
        ),
        bad(
            "db/sync.sql",
            "UPDATE orders AS o  -- expect\n   SET status = s.status\n  FROM shipments AS s;\n",
            note="UPDATE ... FROM without WHERE joins every order with every shipment.",
        ),
        bad(
            "src/billing/plans.ts",
            "export async function reset(db: Pool) {\n"
            "  await db.query('update accounts set plan = $1', ['free']);  // expect\n"
            "}\n",
            note="Lower-case SQL passed to a driver's query() call.",
        ),
        good(
            "db/backfill.sql",
            "UPDATE accounts\n   SET plan = 'free'\n WHERE plan IS NULL;\n",
        ),
        good(
            "db/migrations/0045_flags.sql",
            "CREATE TABLE feature_flags (name text PRIMARY KEY, enabled boolean);\n"
            "UPDATE feature_flags SET enabled = false;\n",
            note="A table created earlier in the same migration has no rows to lose.",
        ),
        good(
            "db/upsert.sql",
            "INSERT INTO counters (name, value) VALUES ('hits', 1)\n"
            "ON CONFLICT (name) DO UPDATE SET value = counters.value + 1;\n",
            note="ON CONFLICT DO UPDATE only touches the conflicting row.",
        ),
        good(
            "app/users.py",
            "def deactivate(cur, ids):\n"
            '    sql = "UPDATE users SET active = 0"\n'
            '    sql += " WHERE id = ANY(%s)"\n'
            "    cur.execute(sql, (ids,))\n",
            note="A string assigned and extended later is not a whole statement.",
        ),
    ],
    "sql/drop-table": [
        bad(
            "migrations/0012_remove_legacy.sql",
            "DROP TABLE legacy_invoices;  -- expect\n",
        ),
        bad(
            "db/migrate/20240101_cleanup.sql",
            "-- +goose Up\n"
            "DROP TABLE IF EXISTS user_tokens;  -- expect\n"
            "\n"
            "-- +goose Down\n"
            "CREATE TABLE user_tokens (id bigint PRIMARY KEY);\n",
            note="Only the down section of a goose migration is exempt.",
        ),
        bad(
            "db/migration/V42__shut_down.sql",
            "DROP SCHEMA billing CASCADE;  -- expect\n",
            note="Flyway runs this as an up migration; dropping a schema drops all its tables.",
        ),
        good(
            "migrations/0012_remove_legacy.down.sql",
            "DROP TABLE legacy_invoices;\n",
            note="A down migration reverts what its up migration created.",
        ),
        good(
            "db/schema.sql",
            "DROP TABLE IF EXISTS settings;\n"
            "CREATE TABLE settings (key text PRIMARY KEY, value text NOT NULL);\n",
            note="A table dropped and created again in the same script is rebuilt.",
        ),
        good(
            "db/report.sql",
            "DROP TEMPORARY TABLE IF EXISTS tmp_totals;\n",
            note="Temporary tables hold no lasting data.",
        ),
    ],
    "sql/drop-column": [
        bad(
            "migrations/0013_drop_fax.sql",
            "ALTER TABLE customers DROP COLUMN fax;  -- expect\n",
        ),
        bad(
            "migrations/0014_cleanup.sql",
            "ALTER TABLE orders\n  ADD COLUMN note text,\n  DROP legacy_ref;  -- expect\n",
            note="MySQL allows DROP without COLUMN.",
        ),
        good(
            "migrations/0015_constraints.sql",
            "ALTER TABLE orders DROP CONSTRAINT orders_total_check;\n"
            "ALTER TABLE orders ALTER COLUMN status DROP DEFAULT;\n",
            note="Dropping constraints and defaults keeps the data.",
        ),
        good(
            "migrations/0016_add_note/down.sql",
            "ALTER TABLE orders DROP COLUMN note;\n",
            note="Reverting an added column in a down migration.",
        ),
    ],
    "sql/truncate": [
        bad("db/reset.sql", "TRUNCATE TABLE events;  -- expect\n"),
        bad(
            "app/jobs.py",
            'def rotate(cur):\n    cur.execute("TRUNCATE audit_log RESTART IDENTITY")  # expect\n',
        ),
        good(
            "db/reset.sql",
            "-- TRUNCATE TABLE events;\n"
            "DELETE FROM events WHERE created_at < now() - interval '90 days';\n",
            note="A commented-out statement does not run.",
        ),
        good(
            "tests/fixtures/reset.sql",
            "TRUNCATE TABLE events;\n",
            note="Test fixtures reset their data.",
        ),
    ],
    "sql/not-null-without-default": [
        bad(
            "migrations/0020_region.sql",
            "ALTER TABLE customers ADD COLUMN region text NOT NULL;  -- expect\n",
            note="Fails on any table that already has rows.",
        ),
        bad(
            "migrations/0021_flags.sql",
            "ALTER TABLE accounts\n"
            "  ADD COLUMN created_by bigint NULL,\n"
            "  ADD COLUMN tier smallint NOT NULL;  -- expect\n",
        ),
        good(
            "migrations/0020_region.sql",
            "ALTER TABLE customers ADD COLUMN region text NOT NULL DEFAULT 'eu';\n",
        ),
        good(
            "migrations/0022_items.sql",
            "CREATE TABLE items (id bigint PRIMARY KEY);\n"
            "ALTER TABLE items ADD COLUMN sku text NOT NULL;\n",
            note="A table created in the same migration is still empty.",
        ),
        bad(
            "migrations/0024_tenant.sql",
            "CREATE TABLE IF NOT EXISTS users (id bigint PRIMARY KEY);\n"
            "ALTER TABLE users ADD COLUMN tenant_id bigint NOT NULL;  -- expect\n",
            note="CREATE TABLE IF NOT EXISTS does nothing when users already exists.",
        ),
        good(
            "migrations/0023_ids.sql",
            "ALTER TABLE events ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY NOT NULL;\n"
            "ALTER TABLE events ADD COLUMN IF NOT EXISTS note text;\n",
        ),
    ],
    "sql/grant-all": [
        bad("db/roles.sql", "GRANT ALL PRIVILEGES ON DATABASE shop TO reporting;  -- expect\n"),
        bad("db/roles.sql", "GRANT ALL ON ALL TABLES IN SCHEMA public TO app;  -- expect\n"),
        bad(
            "db/roles.sql",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO app;  -- expect\n",
            note="Default privileges apply GRANT ALL to every table created later.",
        ),
        bad("db/roles.sql", "ALTER ROLE app WITH SUPERUSER;  -- expect\n"),
        good("db/roles.sql", "GRANT SELECT ON ALL TABLES IN SCHEMA public TO reporting;\n"),
        good(
            "db/roles.sql",
            "GRANT SELECT, INSERT, UPDATE ON orders TO app;\nREVOKE ALL ON orders FROM PUBLIC;\n",
        ),
    ],
    "sql/policy-user-metadata": [
        bad(
            "supabase/migrations/20240501120000_reports.sql",
            'create policy "admins read all" on public.reports for select  -- expect\n'
            "  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');\n",
            note="Every user can set their own user_metadata, so anyone can claim to be admin.",
        ),
        bad(
            "supabase/migrations/20240501120100_orders.sql",
            'create policy "staff" on public.orders for all using (  -- expect\n'
            "  exists (select 1 from auth.users u\n"
            "          where u.id = auth.uid() and u.raw_user_meta_data ->> 'staff' = 'true'));\n",
        ),
        good(
            "supabase/migrations/20240501120000_reports.sql",
            'create policy "admins read all" on public.reports for select\n'
            "  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');\n",
            note="app_metadata can only be written by the server.",
        ),
        good(
            "supabase/migrations/20240501120100_orders.sql",
            'create policy "own rows" on public.orders for select\n'
            "  using ((select auth.uid()) = user_id);\n",
        ),
    ],
    "sql/rls-disabled": [
        bad(
            "supabase/migrations/20240502090000_profiles.sql",
            "alter table public.profiles disable row level security;  -- expect\n",
            note="In Supabase, anon and authenticated can now read and write every profile.",
        ),
        bad(
            "supabase/migrations/20240502090100_orders.sql",
            "create table public.orders (  -- expect\n"
            "  id bigint generated always as identity primary key,\n"
            "  user_id uuid not null references auth.users,\n"
            "  total numeric not null\n"
            ");\n",
            note="A new public table without RLS is open through the Supabase API (warning).",
        ),
        bad(
            "db/migrations/0050_reports.sql",
            "ALTER TABLE reports NO FORCE ROW LEVEL SECURITY;  -- expect\n",
            note="The table owner is no longer bound by the policies (warning).",
        ),
        good(
            "supabase/migrations/20240502090100_orders.sql",
            "create table public.orders (\n"
            "  id bigint generated always as identity primary key,\n"
            "  user_id uuid not null references auth.users\n"
            ");\n"
            "alter table public.orders enable row level security;\n",
        ),
        good(
            "supabase/migrations/20240502090200_audit.sql",
            "create table private.audit_log (id bigint primary key, payload jsonb);\n",
            note="Tables outside the exposed public schema are not reachable through the API.",
        ),
        good(
            "supabase/migrations/20240502090300_profiles.down.sql",
            "alter table public.profiles disable row level security;\n",
            note="A down migration reverts an earlier ENABLE.",
        ),
    ],
    "sql/permissive-policy": [
        bad(
            "supabase/migrations/20240503100000_profiles.sql",
            'create policy "anyone can update" on public.profiles for update using (true);  -- expect\n',
            note="No TO clause means PUBLIC: every visitor can change every profile.",
        ),
        bad(
            "supabase/migrations/20240503100100_messages.sql",
            'create policy "signed-in insert" on public.messages  -- expect\n'
            "  for insert to authenticated with check (true);\n",
            note="Anyone who signs up can insert any row (warning).",
        ),
        bad(
            "supabase/migrations/20240503100200_posts.sql",
            'create policy "public read" on public.posts for select to anon using (1 = 1);  -- expect\n',
            note="Public read is often intended, so a SELECT policy is only a note.",
        ),
        good(
            "supabase/migrations/20240503100000_profiles.sql",
            'create policy "own row" on public.profiles for update\n'
            "  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);\n",
        ),
        good(
            "supabase/migrations/20240503100300_posts.sql",
            'create policy "read published" on public.posts for select using (published = true);\n',
        ),
        good(
            "supabase/migrations/20240503100400_jobs.sql",
            'create policy "workers" on public.jobs for all to service_role using (true);\n'
            'create policy "tenant" on public.jobs as restrictive for all using (true);\n',
            note="service_role bypasses RLS anyway, and a restrictive policy only narrows.",
        ),
    ],
    "sql/security-definer-search-path": [
        bad(
            "supabase/migrations/20240504080000_handle_new_user.sql",
            "create or replace function public.handle_new_user() returns trigger  -- expect\n"
            "language plpgsql security definer as $$\n"
            "begin insert into public.profiles (id) values (new.id); return new; end; $$;\n",
        ),
        bad(
            "db/migrations/0051_grant_role.sql",
            "alter function public.grant_role(uuid) security definer;  -- expect\n",
        ),
        good(
            "supabase/migrations/20240504080000_handle_new_user.sql",
            "create or replace function public.handle_new_user() returns trigger\n"
            "language plpgsql security definer set search_path = '' as $$\n"
            "begin insert into public.profiles (id) values (new.id); return new; end; $$;\n",
        ),
        good(
            "db/migrations/0052_add.sql",
            "create function public.add(a int, b int) returns int\n"
            "language sql immutable as $$ select a + b $$;\n",
            note="SECURITY INVOKER (the default) runs with the caller's rights.",
        ),
        good(
            "db/migrations/0053_audit.sql",
            "create function audit.log_change() returns trigger\n"
            "language plpgsql security definer as $$ begin return new; end; $$;\n"
            "alter function audit.log_change() set search_path = pg_catalog, pg_temp;\n",
            note="A later ALTER FUNCTION in the same file pins the path.",
        ),
    ],
    "sql/grant-to-public": [
        bad(
            "supabase/migrations/20240505070000_orders.sql",
            "grant update, delete on public.orders to anon;  -- expect\n",
        ),
        bad(
            "supabase/migrations/20240505070100_promote.sql",
            "create function public.promote_user(target uuid) returns void  -- expect\n"
            "language sql security definer set search_path = '' as $$\n"
            "  update public.profiles set role = 'admin' where id = target;\n"
            "$$;\n",
            note="Postgres lets PUBLIC execute a new function unless it is revoked.",
        ),
        bad(
            "db/roles.sql",
            "GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public"
            " TO PUBLIC;  -- expect\n",
            note="Every privilege listed one by one is still write access for everyone.",
        ),
        good(
            "supabase/migrations/20240505070200_products.sql",
            "grant select on public.products to anon;\n",
            note="Read grants are how Supabase exposes tables; RLS limits the rows.",
        ),
        good(
            "supabase/migrations/20240505070100_promote.sql",
            "create function public.promote_user(target uuid) returns void\n"
            "language sql security definer set search_path = '' as $$\n"
            "  update public.profiles set role = 'admin' where id = target;\n"
            "$$;\n"
            "revoke execute on function public.promote_user(uuid) from public, anon, authenticated;\n"
            "grant execute on function public.promote_user(uuid) to service_role;\n",
        ),
    ],
}
