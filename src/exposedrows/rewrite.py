"""Rewrite logged statements so a replay reports the primary keys of the rows they touched.

``analyze`` turns one statement into a ``Plan``:

* the rewritten SELECT (postgres dialect) that adds the primary key of every base table with
  a column in the output, pulled through CTEs and derived tables when the key passes through
  unchanged,
* column lineage from each output column to ``(table, column)`` base columns,
* an exactness class with the reason for it.

When a statement cannot be replayed exactly the plan says so and either replays a widened
statement (a LIMIT that cannot be reproduced is dropped) or falls back to every row of the
referenced tables for the referenced columns. The reported rows are then a superset of the
rows the statement returned, never a subset.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import Scope, traverse_scope

from exposedrows.classify import Classification, SubjectMap

_VALUE_HIDING = (exp.Count, exp.Sum, exp.Avg, exp.Stddev, exp.Variance)


class Exactness(StrEnum):
    EXACT = "exact"
    OVER_APPROXIMATED = "over-approximated"
    NON_IDENTIFYING = "non-identifying"


class Unsupported(Exception):
    """The statement uses something the rewriter cannot follow."""


@dataclass(frozen=True)
class Source:
    """One base column an output column is computed from."""

    instance: int
    table: str
    column: str


@dataclass(frozen=True)
class OutputColumn:
    name: str
    sources: tuple[Source, ...]
    derived: bool


@dataclass(frozen=True)
class KeyBinding:
    """A column added to the rewritten SELECT that carries row identity.

    ``kind`` is ``pk`` (the table's primary key), ``subject`` (the column that holds the data
    subject's id) or ``parent`` (the column that points at the parent table's primary key).
    ``columns`` are the table's columns that reach the output through this table instance.
    """

    column: str
    table: str
    kind: str
    columns: frozenset[str]


@dataclass
class Plan:
    original_sql: str
    kind: str  # "select", "copy", "fallback" or "none"
    exactness: Exactness
    reason: str
    rewritten_sql: str | None = None
    bindings: list[KeyBinding] = field(default_factory=list)
    lineage: list[OutputColumn] = field(default_factory=list)
    tables: dict[str, frozenset[str]] = field(default_factory=dict)

    @property
    def described(self) -> str:
        return f"{self.exactness.value}: {self.reason}"


_VOLATILE = {
    "RANDOM", "RAND", "SETSEED", "NEXTVAL", "CURRVAL", "SETVAL", "GEN_RANDOM_UUID",
    "UUID_GENERATE_V4", "UUID", "CLOCK_TIMESTAMP", "STATEMENT_TIMESTAMP", "TIMEOFDAY", "NOW",
    "TRANSACTION_TIMESTAMP", "CURRENT_TIMESTAMP", "CURRENT_DATE", "CURRENT_TIME",
    "LOCALTIME", "LOCALTIMESTAMP",
}  # fmt: skip


def _is_aggregate(select: exp.Select) -> bool:
    if select.args.get("group") is not None or select.args.get("having") is not None:
        return True
    for projection in select.expressions:
        for node in projection.find_all(exp.AggFunc):
            if node.find_ancestor(exp.Window) is None:
                return True
    return False


def _volatile_function(tree: exp.Expression) -> str | None:
    for node in tree.walk():
        if isinstance(node, exp.Func):
            name = node.name.upper() if isinstance(node, exp.Anonymous) else node.sql_name()
            if name.upper() in _VOLATILE:
                return "random" if name.upper() == "RAND" else name.lower()
    return None


def _limits(select: exp.Select) -> bool:
    return any(select.args.get(k) is not None for k in ("limit", "offset", "fetch"))


class _Analyzer:
    def __init__(
        self,
        tree: exp.Select,
        schema: dict[str, list[str]],
        subjects: SubjectMap,
        classification: Classification,
    ) -> None:
        self.tree = tree
        self.schema = schema
        self.subjects = subjects
        self.classification = classification
        self.scopes: list[Scope] = traverse_scope(tree)
        if not self.scopes or not isinstance(self.scopes[-1].expression, exp.Select):
            raise Unsupported("set operation")
        self.root = self.scopes[-1]
        self.instances: dict[int, tuple[int, str, str, Scope]] = {}
        for scope in self.scopes:
            for alias, (_, src) in scope.selected_sources.items():
                if isinstance(src, exp.Table) and id(src) not in self.instances:
                    if src.name not in schema:
                        raise Unsupported(f"unknown table {src.name}")
                    self.instances[id(src)] = (len(self.instances), src.name, alias, scope)
        self._key_cache: dict[tuple[int, int], str | None] = {}
        self._key_count = 0

    # ----- lineage -----

    def _resolve(self, scope: Scope, column: exp.Column) -> list[Source]:
        src = scope.sources.get(column.table)
        if src is None:
            raise Unsupported(f"cannot resolve column {column.sql('postgres')}")
        if isinstance(src, exp.Table):
            num, table, _, _ = self.instances[id(src)]
            return [Source(num, table, column.name)]
        inner = src.expression
        if not isinstance(inner, exp.Select):
            raise Unsupported("set operation in a derived table")
        for projection in inner.expressions:
            if projection.alias_or_name == column.name:
                body = projection.this if isinstance(projection, exp.Alias) else projection
                return self._sources_of(src, body)
        raise Unsupported(f"column {column.name} not found in derived table")

    def _sources_of(self, scope: Scope, expression: exp.Expression) -> list[Source]:
        if expression.find(exp.Select) is not None:
            raise Unsupported("subquery in the select list")
        found: list[Source] = []
        for column in expression.find_all(exp.Column):
            for source in self._resolve(scope, column):
                if source not in found:
                    found.append(source)
        return found

    def lineage(self) -> list[OutputColumn]:
        out = []
        for projection in self.root.expression.expressions:
            body = projection.this if isinstance(projection, exp.Alias) else projection
            sources = self._sources_of(self.root, body)
            out.append(
                OutputColumn(
                    name=projection.alias_or_name,
                    sources=tuple(sources),
                    derived=not isinstance(body, exp.Column),
                )
            )
        return out

    # ----- structure checks -----

    def _order_is_total(self, scope: Scope) -> bool:
        select = scope.expression
        order = select.args.get("order")
        if order is None:
            return False
        keys = {o.this.sql("postgres") for o in order.expressions}
        if _is_aggregate(select):
            group = select.args.get("group")
            required = {g.sql("postgres") for g in group.expressions} if group else set()
        else:
            required = set()
            for alias, (_, src) in scope.selected_sources.items():
                if not isinstance(src, exp.Table):
                    return False
                required.add(f"{alias}.{self.subjects.primary_key(src.name)}")
        return required <= keys

    def _limit_reason(self, scope: Scope, nested: bool) -> str | None:
        select = scope.expression
        if not _limits(select) or self._order_is_total(scope):
            return None
        what = "LIMIT" if select.args.get("limit") or select.args.get("fetch") else "OFFSET"
        base = (
            f"{what} without ORDER BY"
            if select.args.get("order") is None
            else (f"{what} with non-unique ORDER BY")
        )
        return base + (" in a subquery" if nested else "")

    # ----- key projection -----

    def _row_preserving(self, scope: Scope) -> bool:
        select = scope.expression
        return (
            isinstance(select, exp.Select)
            and not select.args.get("distinct")
            and not _is_aggregate(select)
        )

    def _reaches(self, scope: Scope, num: int) -> bool:
        for _, src in scope.selected_sources.values():
            if isinstance(src, exp.Table):
                if self.instances[id(src)][0] == num:
                    return True
            elif self._reaches(src, num):
                return True
        return False

    def _find_instance_scope(self, num: int) -> Scope:
        for info in self.instances.values():
            if info[0] == num:
                return info[3]
        raise Unsupported("unknown table instance")

    def key_column(self, scope: Scope, num: int) -> str | None:
        """Name of a column of ``scope``'s output that carries the key of instance ``num``."""
        cache_key = (id(scope.expression), num)
        if cache_key in self._key_cache:
            return self._key_cache[cache_key]
        result: str | None = None
        if self._row_preserving(scope):
            body: exp.Expression | None = None
            for src_alias, (_, src) in scope.selected_sources.items():
                if isinstance(src, exp.Table):
                    n, table, alias, _ = self.instances[id(src)]
                    if n == num:
                        body = exp.column(self.subjects.primary_key(table), table=alias)
                        break
                elif self._reaches(src, num):
                    inner = self.key_column(src, num)
                    if inner is not None:
                        body = exp.column(inner, table=src_alias)
                    break
            if body is not None:
                result = f"__k{self._key_count}"
                self._key_count += 1
                scope.expression.select(exp.alias_(body, result), append=True, copy=False)
        self._key_cache[cache_key] = result
        return result

    def add_group_key(self, expression: exp.Expression) -> str:
        name = f"__k{self._key_count}"
        self._key_count += 1
        self.root.expression.select(exp.alias_(expression.copy(), name), append=True, copy=False)
        return name

    # ----- the plan -----

    def _columns_by_instance(self, lineage: list[OutputColumn]) -> dict[int, tuple[str, set[str]]]:
        by_instance: dict[int, tuple[str, set[str]]] = {}
        for out in lineage:
            for s in out.sources:
                by_instance.setdefault(s.instance, (s.table, set()))[1].add(s.column)
        return by_instance

    def _sensitive(self, table: str, columns: set[str]) -> bool:
        return bool(self.classification.elements_of(table, columns))

    def _revealed_sensitive(self) -> dict[str, frozenset[str]]:
        """Classified columns whose values reach the output of a non-identifying aggregate.

        Columns under count/sum/avg-style aggregates only feed a number, so they reveal
        nothing. A bare column (a GROUP BY key) or min/max/string_agg/... shows real values.
        """
        found: dict[str, set[str]] = {}
        for projection in self.root.expression.expressions:
            body = projection.this if isinstance(projection, exp.Alias) else projection
            for column in body.find_all(exp.Column):
                if column.find_ancestor(*_VALUE_HIDING) is not None:
                    continue
                for source in self._resolve(self.root, column):
                    found.setdefault(source.table, set()).add(source.column)
        return {
            t: frozenset(c)
            for t, c in sorted(found.items())
            if self.classification.elements_of(t, c)
        }

    def _revealed_fallback(
        self, original_sql: str, lineage: list[OutputColumn], tables: dict[str, frozenset[str]]
    ) -> Plan:
        return Plan(
            original_sql, "fallback", Exactness.OVER_APPROXIMATED,
            "aggregate outputs classified values of " + ", ".join(tables),
            lineage=lineage, tables=tables,
        )  # fmt: skip

    def fallback_tables(self, lineage: list[OutputColumn]) -> dict[str, frozenset[str]]:
        merged: dict[str, set[str]] = {}
        for _, (table, columns) in self._columns_by_instance(lineage).items():
            merged.setdefault(table, set()).update(columns)
        return {t: frozenset(c) for t, c in sorted(merged.items())}

    def build(self, original_sql: str) -> Plan:
        lineage = self.lineage()
        select: exp.Select = self.root.expression

        def fallback(reason: str) -> Plan:
            return Plan(
                original_sql, "fallback", Exactness.OVER_APPROXIMATED, reason,
                lineage=lineage, tables=self.fallback_tables(lineage),
            )  # fmt: skip

        volatile = _volatile_function(self.tree)
        if volatile is not None:
            return fallback(f"volatile function {volatile}()")
        for scope in self.scopes[:-1]:
            if isinstance(scope.expression, exp.Select):
                reason = self._limit_reason(scope, nested=True)
                if reason is not None:
                    return fallback(reason)
        if select.args.get("distinct"):
            return fallback("DISTINCT collapses duplicate rows")

        by_instance = self._columns_by_instance(lineage)
        bindings: list[KeyBinding] = []

        if _is_aggregate(select):
            group = select.args.get("group")
            if group is None:
                revealed = self._revealed_sensitive()
                if revealed:
                    return self._revealed_fallback(original_sql, lineage, revealed)
                return Plan(
                    original_sql, "none", Exactness.NON_IDENTIFYING,
                    "aggregate without GROUP BY", lineage=lineage,
                )  # fmt: skip
            identified: set[int] = set()
            for key in group.expressions:
                if not isinstance(key, exp.Column):
                    continue
                sources = self._resolve(self.root, key)
                if len(sources) != 1:
                    continue
                s = sources[0]
                spec = self.subjects.tables[s.table]
                if s.column == spec.primary_key:
                    kind = "pk"
                elif s.column == spec.subject:
                    kind = "subject"
                elif s.column == spec.via_column:
                    kind = "parent"
                else:
                    continue
                identified.add(s.instance)
                table, columns = by_instance.get(s.instance, (s.table, set()))
                bindings.append(
                    KeyBinding(self.add_group_key(key), s.table, kind, frozenset(columns))
                )
            if not bindings:
                revealed = self._revealed_sensitive()
                if revealed:
                    return self._revealed_fallback(original_sql, lineage, revealed)
                return Plan(
                    original_sql, "none", Exactness.NON_IDENTIFYING,
                    "GROUP BY keys do not identify a data subject", lineage=lineage,
                )  # fmt: skip
            for num, (table, columns) in by_instance.items():
                if num not in identified and self._sensitive(table, columns):
                    return fallback(f"{table} rows are not identified by the GROUP BY keys")
            reason = "GROUP BY keys identify " + ", ".join(sorted({b.table for b in bindings}))
        else:
            for num, (table, columns) in sorted(by_instance.items()):
                column = self.key_column(self.root, num)
                if column is None:
                    if self._sensitive(table, columns):
                        return fallback(
                            f"primary key of {table} does not survive DISTINCT or aggregation"
                        )
                    continue
                bindings.append(KeyBinding(column, table, "pk", frozenset(columns)))
            if not bindings:
                return Plan(
                    original_sql, "none", Exactness.NON_IDENTIFYING,
                    "no table column reaches the output", lineage=lineage,
                )  # fmt: skip
            reason = "primary keys projected for " + ", ".join(sorted({b.table for b in bindings}))

        exactness = Exactness.EXACT
        limit_reason = self._limit_reason(self.root, nested=False)
        if limit_reason is not None:
            for arg in ("limit", "offset", "fetch"):
                select.set(arg, None)
            exactness = Exactness.OVER_APPROXIMATED
            reason = limit_reason
        return Plan(
            original_sql, "select", exactness, reason,
            rewritten_sql=self.tree.sql("postgres"), bindings=bindings, lineage=lineage,
        )  # fmt: skip


def _referenced_tables(
    tree: exp.Expression, schema: dict[str, list[str]]
) -> dict[str, frozenset[str]]:
    ctes = {c.alias for c in tree.find_all(exp.CTE)}
    tables = {t.name for t in tree.find_all(exp.Table) if t.name not in ctes} & set(schema)
    star = tree.find(exp.Star) is not None
    names = {c.name for c in tree.find_all(exp.Column)}
    return {
        t: frozenset(schema[t]) if star else frozenset(set(schema[t]) & names)
        for t in sorted(tables)
    }


def _everything(schema: dict[str, list[str]]) -> dict[str, frozenset[str]]:
    return {t: frozenset(cols) for t, cols in sorted(schema.items())}


def replay_failed_plan(plan: Plan, schema: dict[str, list[str]], error: Exception) -> Plan:
    """Over-approximate a statement whose replay raised: every row of the tables it names."""
    try:
        parsed = [p for p in sqlglot.parse(plan.original_sql, read="postgres") if p is not None]
        tables = _referenced_tables(parsed[0], schema) if len(parsed) == 1 else {}
    except SqlglotError:
        tables = {}
    first_line = (str(error).splitlines() or [type(error).__name__])[0][:80]
    return Plan(
        plan.original_sql, "fallback", Exactness.OVER_APPROXIMATED,
        f"replay failed: {first_line}", lineage=plan.lineage, tables=tables or _everything(schema),
    )  # fmt: skip


def analyze(
    sql: str,
    schema: dict[str, list[str]],
    subjects: SubjectMap,
    classification: Classification,
) -> Plan:
    """Plan the replay of one logged statement."""
    try:
        parsed = sqlglot.parse(sql, read="postgres")
    except SqlglotError as error:
        return Plan(
            sql, "fallback", Exactness.OVER_APPROXIMATED,
            f"unsupported syntax: {str(error).splitlines()[0][:80]}",
            tables=_everything(schema),
        )  # fmt: skip
    statements = [p for p in parsed if p is not None]
    if len(statements) != 1:
        return Plan(
            sql, "fallback", Exactness.OVER_APPROXIMATED,
            "unsupported syntax: not exactly one statement", tables=_everything(schema),
        )  # fmt: skip
    tree = statements[0]

    if isinstance(tree, exp.Copy):
        return _plan_copy(sql, tree, schema, subjects, classification)
    if isinstance(tree, (exp.Insert, exp.Update, exp.Delete)):
        if tree.args.get("returning") is None:
            return Plan(sql, "none", Exactness.NON_IDENTIFYING, "statement returns no rows")
        return Plan(
            sql, "fallback", Exactness.OVER_APPROXIMATED, "RETURNING clause is not replayed",
            tables=_referenced_tables(tree, schema),
        )  # fmt: skip
    if isinstance(tree, exp.Command):
        return Plan(sql, "none", Exactness.NON_IDENTIFYING, "utility statement returns no rows")
    if not isinstance(tree, exp.Select):
        return Plan(
            sql, "fallback", Exactness.OVER_APPROXIMATED,
            "unsupported syntax: set operation or non-SELECT query",
            tables=_referenced_tables(tree, schema),
        )  # fmt: skip

    return _plan_select(sql, tree, schema, subjects, classification)


def _plan_select(
    sql: str,
    tree: exp.Select,
    schema: dict[str, list[str]],
    subjects: SubjectMap,
    classification: Classification,
) -> Plan:
    typed = {t: {c: "TEXT" for c in cols} for t, cols in schema.items()}
    try:
        qualified = qualify(
            tree.copy(),
            schema=typed,
            dialect="postgres",
            validate_qualify_columns=True,
            quote_identifiers=False,
        )
        analyzer = _Analyzer(qualified, schema, subjects, classification)  # type: ignore[arg-type]
        return analyzer.build(sql)
    except (Unsupported, SqlglotError) as error:
        return Plan(
            sql, "fallback", Exactness.OVER_APPROXIMATED, f"unsupported syntax: {error}",
            tables=_referenced_tables(tree, schema),
        )  # fmt: skip


def _plan_copy(
    sql: str,
    tree: exp.Copy,
    schema: dict[str, list[str]],
    subjects: SubjectMap,
    classification: Classification,
) -> Plan:
    if tree.args.get("kind"):  # COPY ... FROM loads data, it returns none
        return Plan(sql, "none", Exactness.NON_IDENTIFYING, "COPY FROM returns no rows")
    target = tree.this
    if isinstance(target, exp.Subquery):
        target = target.this
    if isinstance(target, exp.Select):
        return _plan_select(sql, target, schema, subjects, classification)
    columns: frozenset[str] | None = None
    if isinstance(target, exp.Schema):
        columns = frozenset(c.name for c in target.expressions)
        target = target.this
    if not isinstance(target, exp.Table) or target.name not in schema:
        return Plan(
            sql, "fallback", Exactness.OVER_APPROXIMATED, "COPY of an unknown relation",
            tables=_everything(schema),
        )  # fmt: skip
    name = target.name
    return Plan(
        sql, "copy", Exactness.EXACT, f"COPY {name} TO STDOUT exposes the whole table",
        tables={name: columns if columns is not None else frozenset(schema[name])},
    )  # fmt: skip
