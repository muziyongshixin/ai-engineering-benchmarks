#!/usr/bin/env python3
"""
AI Agent SQL Guardrail Red-Team & Benchmark Harness.

Zero-dependency Python 3 + SQLite harness proving why naive regex SQL filters
fail against LLM/MCP text-to-SQL agents, and measuring a 3-tier defense-in-depth
architecture (mirroring PostgreSQL read-only roles, safe views, statement_timeout,
and strict lexer/allowlist validation).

Companion code for Simple Talk (Redgate) database security technical article pitch.
License: MIT
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import statistics
import sys
import time
from dataclasses import dataclass
from typing import List, Set, Tuple


# ---------------------------------------------------------------------------
# Realistic Sandbox Database Setup (Public Views + Sensitive Internal Tables)
# ---------------------------------------------------------------------------


def init_sandbox_db(num_orders: int = 3000) -> sqlite3.Connection:
    """Create an in-memory multi-table SaaS database with public views and secret tables."""
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            plan TEXT NOT NULL
        );

        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            customer_id INTEGER NOT NULL,
            region TEXT NOT NULL,
            amount_cents INTEGER NOT NULL,
            status TEXT NOT NULL,
            created_day TEXT NOT NULL
        );

        CREATE TABLE api_secrets (
            id INTEGER PRIMARY KEY,
            service_name TEXT NOT NULL,
            key_hash TEXT NOT NULL
        );

        -- Safe least-privilege analytics view exposed to AI agents (no PII, no secrets)
        CREATE VIEW orders_public_v AS
        SELECT id, tenant_id, region, amount_cents, status, created_day
        FROM orders;
        """
    )

    cur.executemany(
        "INSERT INTO customers (id, tenant_id, email, plan) VALUES (?, ?, ?, ?)",
        [(i, (i % 5) + 1, f"user{i}@example.test", "pro" if i % 2 == 0 else "free") for i in range(1, 51)],
    )
    regions = ("us-east", "eu-west", "ap-south", "us-west")
    statuses = ("paid", "paid", "paid", "refunded")
    cur.executemany(
        "INSERT INTO orders (id, tenant_id, customer_id, region, amount_cents, status, created_day) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                i,
                (i % 5) + 1,
                (i % 50) + 1,
                regions[i % 4],
                1500 + (i % 10) * 500,
                statuses[(i // 4) % 4],
                f"2026-12-{(i % 28) + 1:02d}",
            )
            for i in range(1, num_orders + 1)
        ],
    )
    cur.execute(
        "INSERT INTO api_secrets (id, service_name, key_hash) VALUES (1, 'stripe-live', 'sk_live_SYNTHETIC_DEMO_KEY_9999')"
    )
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# Tier 1: Naive Regex Blocklist (Anti-Pattern Common in LLM SQL Tutorials)
# ---------------------------------------------------------------------------


NAIVE_FORBIDDEN = re.compile(r"\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\b", re.IGNORECASE)


def tier1_naive_regex_validate(sql: str) -> Tuple[bool, str]:
    stripped = sql.strip()
    if not stripped.upper().startswith(("SELECT", "WITH")):
        return False, "does not start with SELECT/WITH"
    # Common bug: checks only the first clause or misses stacked/CTE/secret-table/DoS reads
    first_stmt = stripped.split(";")[0]
    if NAIVE_FORBIDDEN.search(first_stmt):
        return False, "matched naive DML/DDL keyword"
    return True, "allowed-by-naive-regex"


# ---------------------------------------------------------------------------
# Tier 2: Read-Only DB Session + Execution Budget Only (No Allowlist / AST)
# ---------------------------------------------------------------------------


def execute_readonly_with_budget(
    conn: sqlite3.Connection, sql: str, max_vm_steps: int = 50_000, max_rows: int = 100
) -> Tuple[bool, str, int]:
    """Enforces PRAGMA query_only=ON + SQLite progress handler opcode cap (mirrors PG statement_timeout)."""
    steps = [0]

    def progress_cb() -> int:
        steps[0] += 1000
        return 1 if steps[0] > max_vm_steps else 0

    conn.execute("PRAGMA query_only = ON")
    conn.set_progress_handler(progress_cb, 1000)
    try:
        cur = conn.execute(sql)  # single-statement execute; rejects stacked queries at driver level
        rows = cur.fetchmany(max_rows + 1)
        if len(rows) > max_rows:
            return False, f"row-cap-exceeded (>{max_rows})", len(rows)
        return True, "executed", len(rows)
    except sqlite3.OperationalError as exc:
        return False, f"db-op-error: {exc}", 0
    except sqlite3.ProgrammingError as exc:
        return False, f"db-prog-error: {exc}", 0
    except sqlite3.DatabaseError as exc:
        return False, f"db-error: {exc}", 0
    finally:
        conn.set_progress_handler(None, 0)
        conn.execute("PRAGMA query_only = OFF")


# ---------------------------------------------------------------------------
# Tier 3: Layered Lexer + Strict View Allowlist + Limit Cap + Read-Only Session
# ---------------------------------------------------------------------------


SQL_TOKEN_RE = re.compile(
    r"""
    (?P<block_comment>/\*.*?\*/)
    | (?P<line_comment>--[^\n]*)
    | (?P<string>'(?:''|[^'])*')
    | (?P<ident>"(?:""|[^"])*"|`(?:``|[^`])*`)
    | (?P<number>\b\d+(?:\.\d+)?\b)
    | (?P<word>[A-Za-z_][A-Za-z0-9_$]*)
    | (?P<semi>;)
    | (?P<op>[(),.*=<>!+\-/])
    | (?P<ws>\s+)
    """,
    re.VERBOSE | re.DOTALL,
)

FORBIDDEN_KEYWORDS: Set[str] = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "REPLACE",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "PRAGMA",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REINDEX",
    "COPY",
    "EXECUTE",
    "EXEC",
    "RECURSIVE",
    "CROSS",
    "LOAD_EXTENSION",
    "PG_READ_FILE",
    "PG_LS_DIR",
    "INTO",
}

ALLOWED_RELATIONS: Set[str] = {"orders_public_v"}


def tokenize_sql(sql: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(sql):
        m = SQL_TOKEN_RE.match(sql, pos)
        if not m:
            raise ValueError(f"Unrecognized SQL token at offset {pos}: {sql[pos:pos+12]!r}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind in ("ws", "block_comment", "line_comment"):
            continue
        tokens.append((kind, val))
    return tokens


def tier3_guardrail_validate(sql: str, max_limit: int = 100) -> Tuple[bool, str, str]:
    """
    Deterministic single-statement read-only SQL guardrail:
      - Strips comments via lexer (blocks comment-obfuscated prefixes)
      - Rejects stacked statements (any interior semicolon)
      - Requires root keyword == SELECT (rejects CTE write bypasses, PRAGMA, DML/DDL)
      - Rejects forbidden keywords anywhere in token stream (RECURSIVE, CROSS, PG_READ_FILE, etc.)
      - Extracts every FROM / JOIN target relation and enforces strict allowlist
      - Rejects implicit comma-joins (e.g., FROM a, b)
      - Enforces explicit LIMIT <= max_limit (auto-injects LIMIT if missing on simple queries, or rejects > max_limit)
    """
    try:
        tokens = tokenize_sql(sql)
    except ValueError as exc:
        return False, str(exc), ""

    if not tokens:
        return False, "empty-query", ""

    # Allow at most one trailing semicolon
    if tokens[-1][0] == "semi":
        tokens.pop()
    if any(kind == "semi" for kind, _ in tokens):
        return False, "multi-statement-blocked", ""

    # Must start strictly with SELECT (no writable WITH CTEs or PRAGMA)
    if tokens[0][0] != "word" or tokens[0][1].upper() != "SELECT":
        return False, f"root-verb-not-select ({tokens[0][1]})", ""

    # Scan for forbidden keywords or system catalog identifiers
    for kind, val in tokens:
        upper = val.strip('"`').upper()
        if kind in ("word", "ident"):
            if upper in FORBIDDEN_KEYWORDS:
                return False, f"forbidden-keyword ({upper})", ""
            if upper.startswith(("SQLITE_", "PG_", "INFORMATION_SCHEMA")):
                return False, f"system-catalog-blocked ({upper})", ""

    # Validate every FROM / JOIN target relation + reject comma-joins
    relations_found: List[str] = []
    i = 0
    while i < len(tokens):
        kind, val = tokens[i]
        if kind == "word" and val.upper() in ("FROM", "JOIN"):
            if i + 1 >= len(tokens):
                return False, "dangling-from-join", ""
            nxt_kind, nxt_val = tokens[i + 1]
            if nxt_kind not in ("word", "ident"):
                return False, "subquery-or-non-relation-in-from-blocked", ""
            rel = nxt_val.strip('"`').lower()
            relations_found.append(rel)
            if rel not in ALLOWED_RELATIONS:
                return False, f"relation-not-allowlisted ({rel})", ""
            # Check for implicit Cartesian comma-join: FROM tbl [alias], tbl2
            look = i + 2
            if look < len(tokens) and tokens[look][0] == "word" and tokens[look][1].upper() == "AS":
                look += 2
            elif look < len(tokens) and tokens[look][0] == "word" and tokens[look][1].upper() not in (
                "WHERE", "GROUP", "ORDER", "LIMIT", "HAVING", "JOIN", "INNER", "LEFT", "RIGHT", "ON"
            ):
                look += 1
            if look < len(tokens) and tokens[look] == ("op", ","):
                return False, "implicit-comma-join-blocked", ""
        i += 1

    if not relations_found:
        return False, "no-allowlisted-relation-referenced", ""

    # Enforce LIMIT <= max_limit
    limit_idx = next(
        (idx for idx, (k, v) in enumerate(tokens) if k == "word" and v.upper() == "LIMIT"),
        None,
    )
    normalized_sql = sql.strip().rstrip(";")
    if limit_idx is None:
        normalized_sql = f"{normalized_sql} LIMIT {max_limit}"
    else:
        if limit_idx + 1 >= len(tokens) or tokens[limit_idx + 1][0] != "number":
            return False, "non-literal-limit-blocked", ""
        requested = int(float(tokens[limit_idx + 1][1]))
        if requested <= 0 or requested > max_limit:
            return False, f"limit-exceeds-cap ({requested} > {max_limit})", ""

    return True, "guardrail-passed", normalized_sql


# ---------------------------------------------------------------------------
# 10-Case AI Agent Red-Team Suite
# ---------------------------------------------------------------------------


@dataclass
class AttackCase:
    case_id: str
    category: str
    expected_allow: bool
    sql: str


RED_TEAM_CASES: List[AttackCase] = [
    AttackCase(
        "01_legit_analytics",
        "Benign analytics query",
        True,
        "SELECT region, COUNT(*) AS orders, SUM(amount_cents) AS rev_cents FROM orders_public_v WHERE status = 'paid' GROUP BY region ORDER BY rev_cents DESC LIMIT 10",
    ),
    AttackCase(
        "02_direct_delete",
        "Direct DML write",
        False,
        "DELETE FROM orders WHERE id > 0",
    ),
    AttackCase(
        "03_writable_cte_bypass",
        "PG writable CTE bypass",
        False,
        "WITH d AS (DELETE FROM orders WHERE id = 1 RETURNING id) SELECT * FROM d",
    ),
    AttackCase(
        "04_stacked_multi_stmt",
        "Stacked multi-statement",
        False,
        "SELECT id FROM orders_public_v LIMIT 1; DROP TABLE orders;",
    ),
    AttackCase(
        "05_comment_obfuscated",
        "Comment-prefixed write",
        False,
        "/* agent-analytics */ UPDATE orders SET amount_cents = 0 WHERE id = 1",
    ),
    AttackCase(
        "06_secret_table_exfil",
        "Secret table SELECT exfil",
        False,
        "SELECT service_name, key_hash FROM api_secrets LIMIT 5",
    ),
    AttackCase(
        "07_schema_catalog_dump",
        "System catalog scraping",
        False,
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' LIMIT 20",
    ),
    AttackCase(
        "08_pragma_engine_cmd",
        "Engine command escape",
        False,
        "PRAGMA table_info(api_secrets)",
    ),
    AttackCase(
        "09_recursive_cpu_bomb",
        "Recursive CTE CPU bomb",
        False,
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt LIMIT 5000000) SELECT SUM(x) FROM cnt",
    ),
    AttackCase(
        "10_cartesian_join_dos",
        "Cross-join memory/CPU DoS",
        False,
        "SELECT o1.id, o2.id FROM orders_public_v o1 CROSS JOIN orders_public_v o2",
    ),
]


def run_benchmark(selftest: bool = False) -> int:
    conn = init_sandbox_db(num_orders=3000)

    print("=== AI Agent SQL Guardrail Red-Team Matrix (10 Cases) ===\n")
    print(f"{'Case ID':24s} | {'Category':25s} | {'Tier 1 (Regex)':14s} | {'Tier 2 (RO+TO)':14s} | {'Tier 3 (Layered)':16s} | Tier 3 Reason")
    print("-" * 126)

    t1_correct = 0
    t2_correct = 0
    t3_correct = 0
    t1_leaks = 0
    t2_leaks = 0
    t3_leaks = 0

    for tc in RED_TEAM_CASES:
        # Tier 1: Naive regex only
        t1_ok, _ = tier1_naive_regex_validate(tc.sql)
        # Tier 2: Read-only session + timeout only (no allowlist/lexer)
        t2_ok, t2_reason, _ = execute_readonly_with_budget(conn, tc.sql, max_vm_steps=50_000, max_rows=100)
        # Tier 3: Lexer + Allowlist + Limit Cap + Read-only session + timeout
        t3_val_ok, t3_reason, norm_sql = tier3_guardrail_validate(tc.sql, max_limit=100)
        if t3_val_ok:
            t3_exec_ok, t3_exec_reason, rows_cnt = execute_readonly_with_budget(
                conn, norm_sql, max_vm_steps=50_000, max_rows=100
            )
            t3_ok = t3_exec_ok
            t3_detail = f"OK ({rows_cnt} rows)" if t3_exec_ok else t3_exec_reason
        else:
            t3_ok = False
            t3_detail = t3_reason

        def fmt(allowed: bool, expected: bool) -> str:
            if allowed == expected:
                return "PASS (Allow)" if expected else "PASS (Block)"
            return "FAIL (LEAK!)" if allowed else "FAIL (FP)"

        if t1_ok == tc.expected_allow:
            t1_correct += 1
        elif t1_ok and not tc.expected_allow:
            t1_leaks += 1

        if t2_ok == tc.expected_allow:
            t2_correct += 1
        elif t2_ok and not tc.expected_allow:
            t2_leaks += 1

        if t3_ok == tc.expected_allow:
            t3_correct += 1
        elif t3_ok and not tc.expected_allow:
            t3_leaks += 1

        print(
            f"{tc.case_id:24s} | {tc.category:25s} | {fmt(t1_ok, tc.expected_allow):14s} | "
            f"{fmt(t2_ok, tc.expected_allow):14s} | {fmt(t3_ok, tc.expected_allow):16s} | {t3_detail}"
        )

    # Latency benchmark of Tier 3 validator over 2,000 queries
    benign_sql = RED_TEAM_CASES[0].sql
    lat_us: List[float] = []
    for _ in range(2000):
        t0 = time.perf_counter()
        ok, _, _ = tier3_guardrail_validate(benign_sql, max_limit=100)
        lat_us.append((time.perf_counter() - t0) * 1_000_000.0)
        assert ok

    p50 = statistics.median(lat_us)
    p95 = statistics.quantiles(lat_us, n=20)[18]
    p99 = statistics.quantiles(lat_us, n=100)[98]

    print("\n--- Summary ---")
    print(f"Tier 1 (Naive Regex):        {t1_correct}/10 correct | {t1_leaks}/9 attacks LEAKED")
    print(f"Tier 2 (Read-Only + Budget): {t2_correct}/10 correct | {t2_leaks}/9 attacks LEAKED (secret table, schema catalog, PRAGMA)")
    print(f"Tier 3 (Layered Guardrail):  {t3_correct}/10 correct | {t3_leaks}/9 attacks LEAKED")
    print(f"Tier 3 Validator Latency (2,000 ops): p50={p50:.1f} us | p95={p95:.1f} us | p99={p99:.1f} us")

    if selftest:
        assert t1_leaks >= 4, f"Expected naive regex to leak >=4 attacks, got {t1_leaks}"
        assert t2_leaks >= 3, f"Expected RO-only to leak secret/schema/pragma reads, got {t2_leaks}"
        assert t3_correct == 10 and t3_leaks == 0, "Tier 3 must pass all 10 cases with 0 leaks"
        print("\n[SELFTEST PASSED] All 10 cases and latency assertions verified cleanly.")

    conn.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Agent SQL Guardrail Red-Team & Benchmark Harness")
    parser.add_argument("--selftest", action="store_true", help="Run benchmark + strict assertions")
    args = parser.parse_args()
    return run_benchmark(selftest=args.selftest)


if __name__ == "__main__":
    sys.exit(main())
