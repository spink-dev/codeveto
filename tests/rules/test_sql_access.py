"""The Postgres and Supabase access-control rules of the sql pack."""

from __future__ import annotations

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
MIGRATION = "db/migrations/0042_cleanup.sql"
SUPA = "supabase/migrations/20240601000000_init.sql"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(path: str, new: str, old: str | None = None) -> list[tuple[str, int]]:
    result = _review(FileChange.from_texts(path, old, new))
    return sorted((f.rule, f.line) for f in result.findings if f.rule.startswith("sql/"))


def _graded(path: str, new: str) -> list[tuple[str, int, str]]:
    result = _review(FileChange.from_texts(path, None, new))
    assert all(c.status is CoverageStatus.CHECKED for c in result.coverage)
    return sorted(
        (f.rule, f.line, f.severity.value) for f in result.findings if f.rule.startswith("sql/")
    )


GP = "sql/grant-to-public"


def test_every_write_privilege_to_public() -> None:
    text = (
        "GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER"
        " ON ALL TABLES IN SCHEMA public TO PUBLIC;\n"
    )
    assert _hits(MIGRATION, text) == [(GP, 1)]


# --- sql/policy-user-metadata ------------------------------------------------------------

PUM = "sql/policy-user-metadata"


def test_policy_user_metadata_variants() -> None:
    alter = "alter policy p on public.t using ((auth.jwt() #>> '{user_metadata,role}') = 'x');\n"
    assert _graded(SUPA, alter) == [(PUM, 1, "error")]
    check = (
        "create policy p on t for insert with check (auth.jwt()->'user_metadata'->>'a' = 'b');\n"
    )
    assert _graded(SUPA, check) == [(PUM, 1, "error")]


@pytest.mark.parametrize(
    "text",
    [
        'create policy "user_metadata readers" on t for select using (owner = auth.uid());\n',
        "-- never read user_metadata here\ncreate policy p on t using (owner = auth.uid());\n",
        "create policy p on t using (auth.jwt() -> 'app_metadata' ->> 'role' = 'admin');\n",
        "select raw_user_meta_data from auth.users;\n",
    ],
)
def test_policy_user_metadata_quiet(text: str) -> None:
    assert [h for h in _hits(SUPA, text) if h[0] == PUM] == []


# --- sql/rls-disabled --------------------------------------------------------------------

RLS = "sql/rls-disabled"


def test_rls_disabled_severity_follows_context() -> None:
    off = "ALTER TABLE profiles DISABLE ROW LEVEL SECURITY;\n"
    assert _graded(SUPA, off) == [(RLS, 1, "error")]
    assert _graded(MIGRATION, off) == [(RLS, 1, "warning")]
    private = "alter table private.jobs disable row level security;\n"
    assert _graded(SUPA, private) == [(RLS, 1, "warning")]
    mentioned = "alter table public.notes disable row level security;\n"
    mentioned += "create policy p on public.items using (owner = auth.uid());\n"
    assert _graded(MIGRATION, mentioned) == [(RLS, 1, "error")]


def test_rls_missing_on_new_public_tables() -> None:
    table = "create table orders (id bigint primary key);\n"
    assert _graded(SUPA, table) == [(RLS, 1, "warning")]
    assert _graded(MIGRATION, table) == []
    later = table + "alter table public.orders enable row level security;\n"
    assert _graded(SUPA, later) == []
    revoked = table + "revoke all on table orders from anon, authenticated;\n"
    assert _graded(SUPA, revoked) == []
    part = "create table events_2024 partition of public.events for values in (2024);\n"
    assert _graded(SUPA, part) == []
    temp = "create temp table scratch (id int);\n"
    assert _graded(SUPA, temp) == []


# --- sql/permissive-policy ---------------------------------------------------------------

PP = "sql/permissive-policy"


@pytest.mark.parametrize(
    ("text", "severity"),
    [
        ("create policy p on t using (true);\n", "error"),
        ("create policy p on t for insert to public with check (true);\n", "error"),
        ("create policy p on t for delete to anon, authenticated using ((true));\n", "error"),
        ("create policy p on t for delete to authenticated using (1 = 1);\n", "warning"),
        ("create policy p on t for select to anon using (true);\n", "note"),
        ("alter policy p on t using (true);\n", "warning"),
        (
            "create policy p on t for update to anon using (owner = auth.uid());\n"
            "alter policy p on t using (true);\n",
            "error",
        ),
    ],
)
def test_permissive_policy_severity(text: str, severity: str) -> None:
    line = text.count("\n")
    assert [h for h in _graded(SUPA, text) if h[0] == PP] == [(PP, line, severity)]


@pytest.mark.parametrize(
    "text",
    [
        "create policy p on t as restrictive for all using (true);\n",
        "create policy p on t for all to service_role using (true);\n",
        "create policy p on t for select using (published = true);\n",
        "create policy p on t for update using (true = false);\n",
        "create policy p on t for update using ('a' = 'a');\n",
    ],
)
def test_permissive_policy_quiet(text: str) -> None:
    assert [h for h in _hits(SUPA, text) if h[0] == PP] == []


# --- sql/security-definer-search-path ----------------------------------------------------

SD = "sql/security-definer-search-path"


def test_search_path_after_the_body_counts() -> None:
    text = (
        "create function public.f() returns int as $fn$ select 1 $fn$\n"
        "language sql security definer set search_path = public, pg_temp;\n"
    )
    assert [h for h in _hits(SUPA, text) if h[0] == SD] == []
    proc = "create procedure p() language sql security definer as $$ select 1 $$;\n"
    assert [h for h in _hits(MIGRATION, proc) if h[0] == SD] == [(SD, 1)]


def test_long_definer_function_body_is_joined() -> None:
    body = "".join(f"  perform {i};\n" for i in range(90))
    text = (
        "create function public.big() returns void\n"
        "language plpgsql as $$\nbegin\n" + body + "end;\n$$ security definer;\n"
    )
    assert [h for h in _graded(MIGRATION, text) if h[0] == SD] == [(SD, 1, "warning")]


# --- sql/grant-to-public -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "grant insert on public.feedback to anon;\n",
        "alter default privileges in schema public grant insert, update on tables to anon;\n",
        "create function private.f() returns void language sql security definer"
        " set search_path = '' as $$ select 1 $$;\n"
        "grant execute on function private.f() to anon;\n",
    ],
)
def test_grant_to_public_reports(text: str) -> None:
    assert [h for h in _graded(SUPA, text) if h[0] == GP] == [(GP, text.count("\n"), "warning")]


@pytest.mark.parametrize(
    "text",
    [
        "grant select on all tables in schema public to anon;\n",
        "grant all on public.items to anon;\n",
        "grant insert on public.items to authenticated;\n",
        "create function public.f() returns int language sql as $$ select 1 $$;\n"
        "grant execute on function public.f() to anon;\n",
        "create function public.on_signup() returns trigger language plpgsql security definer"
        " set search_path = '' as $$ begin return new; end $$;\n",
        "create function private.f() returns void language sql security definer"
        " set search_path = '' as $$ select 1 $$;\n",
        "alter default privileges in schema public revoke execute on functions from public;\n"
        "create function public.f() returns void language sql security definer"
        " set search_path = '' as $$ select 1 $$;\n",
    ],
)
def test_grant_to_public_quiet(text: str) -> None:
    assert [h for h in _hits(SUPA, text) if h[0] == GP] == []


def test_replacing_a_definer_function_keeps_its_privileges() -> None:
    text = (
        "create or replace function public.f() returns void language sql security definer"
        " set search_path = '' as $$ select 1 $$;\n"
    )
    assert [h for h in _hits(SUPA, text) if h[0] == GP] == []
    assert [h for h in _hits(SUPA, text.replace(" or replace", "")) if h[0] == GP] == [(GP, 1)]
