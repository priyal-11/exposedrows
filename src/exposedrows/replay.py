"""Replay planned statements against point-in-time snapshots and resolve data subjects."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

import duckdb
import sqlglot

from exposedrows.audit import AuditEntry
from exposedrows.classify import Classification, SubjectMap
from exposedrows.rewrite import Exactness, Plan, analyze, replay_failed_plan
from exposedrows.snapshot import Snapshot


@dataclass
class StatementResult:
    """What one statement exposed, as of its own log time."""

    entry: AuditEntry
    plan: Plan
    subjects: dict[int, frozenset[str]] = field(default_factory=dict)
    keys: dict[str, frozenset[int]] = field(default_factory=dict)

    @property
    def exactness(self) -> Exactness:
        return self.plan.exactness

    @property
    def elements(self) -> frozenset[str]:
        found: set[str] = set()
        for elements in self.subjects.values():
            found |= elements
        return frozenset(found)


class _SubjectResolver:
    """Resolves primary keys of a table to data subjects on one point-in-time connection."""

    def __init__(self, con: duckdb.DuckDBPyConnection, subjects: SubjectMap) -> None:
        self.con = con
        self.subjects = subjects
        self._cache: dict[str, dict[int, int]] = {}

    def lookup(self, table: str) -> dict[int, int]:
        if table not in self._cache:
            query = self.subjects.subject_query(table)
            self._cache[table] = {} if query is None else dict(self.con.execute(query).fetchall())
        return self._cache[table]

    def has_subject(self, table: str) -> bool:
        return self.subjects.subject_query(table) is not None


def replay_plan(
    plan: Plan,
    con: duckdb.DuckDBPyConnection,
    subjects: SubjectMap,
    classification: Classification,
) -> tuple[dict[int, set[str]], dict[str, set[int]]]:
    """Run ``plan`` on ``con``; return (subject -> elements, table -> row keys)."""
    resolver = _SubjectResolver(con, subjects)
    exposed: dict[int, set[str]] = {}
    keys: dict[str, set[int]] = {}

    def add_subject(subject: int | None, elements: frozenset[str]) -> None:
        if subject is not None:
            exposed.setdefault(subject, set()).update(elements)

    if plan.kind in ("fallback", "copy"):
        for table, columns in plan.tables.items():
            pk = subjects.primary_key(table)
            rows = [r[0] for r in con.execute(f'SELECT "{pk}" FROM "{table}"').fetchall()]
            keys.setdefault(table, set()).update(rows)
            elements = classification.elements_of(table, columns)
            if resolver.has_subject(table):
                lookup = resolver.lookup(table)
                for row in rows:
                    add_subject(lookup.get(row), elements)
        return exposed, keys

    if plan.kind != "select" or plan.rewritten_sql is None:
        return exposed, keys

    sql = sqlglot.transpile(plan.rewritten_sql, read="postgres", write="duckdb")[0]
    cursor = con.execute(sql)
    names = [d[0] for d in cursor.description]
    rows = cursor.fetchall()
    for binding in plan.bindings:
        index = names.index(binding.column)
        values = {row[index] for row in rows if row[index] is not None}
        elements = classification.elements_of(binding.table, binding.columns)
        spec = subjects.tables[binding.table]
        if binding.kind == "pk":
            keys.setdefault(binding.table, set()).update(values)
            if resolver.has_subject(binding.table):
                lookup = resolver.lookup(binding.table)
                for value in values:
                    add_subject(lookup.get(value), elements)
        elif binding.kind == "subject":
            for value in values:
                add_subject(value, elements)
        elif binding.kind == "parent" and spec.via_table is not None:
            lookup = resolver.lookup(spec.via_table)
            for value in values:
                add_subject(lookup.get(value), elements)
    return exposed, keys


def scope_statements(
    entries: Iterable[AuditEntry],
    snapshot: Snapshot,
    subjects: SubjectMap,
    classification: Classification,
) -> list[StatementResult]:
    """Plan and replay each statement as of its own log time."""
    schema = snapshot.schema()
    results = []
    for entry in entries:
        plan = analyze(entry.sql, schema, subjects, classification)
        result = StatementResult(entry=entry, plan=plan)
        if plan.kind != "none":
            con = snapshot.as_of(entry.log_time)
            try:
                try:
                    exposed, keys = replay_plan(plan, con, subjects, classification)
                except duckdb.Error as error:
                    plan = replay_failed_plan(plan, schema, error)
                    result.plan = plan
                    exposed, keys = replay_plan(plan, con, subjects, classification)
            finally:
                con.close()
            result.subjects = {s: frozenset(e) for s, e in sorted(exposed.items())}
            result.keys = {t: frozenset(k) for t, k in sorted(keys.items())}
        results.append(result)
    return results
