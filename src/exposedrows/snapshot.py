"""Point-in-time reconstruction of the database from a base snapshot and a change log.

The base snapshot is one Parquet file per table. The change log is one Parquet file with
the columns ``seq`` (total order), ``ts`` (UTC timestamp), ``table_name``, ``op``
(insert, update or delete), ``pk`` (integer primary key) and ``image`` (the full row as
JSON: the new row for insert and update, the removed row for delete).

``as_of(ts)`` returns a DuckDB connection with one view per table showing the table as it
was at ``ts``: base rows not touched by any change up to ``ts``, plus the latest image of
every touched key that was not deleted. A change stamped exactly ``ts`` is included.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import duckdb

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

CHANGE_COLUMNS = ("seq", "ts", "table_name", "op", "pk", "image")


def _quote_path(path: Path) -> str:
    return "'" + str(path).replace("'", "''") + "'"


def to_utc_naive(ts: datetime) -> datetime:
    """UTC wall-clock time without a zone, the representation stored in the change log."""
    if ts.tzinfo is None:
        return ts
    return ts.astimezone(UTC).replace(tzinfo=None)


class Snapshot:
    def __init__(
        self,
        base_dir: Path | str,
        changes: Path | str | None,
        primary_keys: dict[str, str],
    ) -> None:
        self.base_dir = Path(base_dir)
        self.changes = Path(changes) if changes is not None else None
        self.primary_keys = primary_keys
        files = sorted(self.base_dir.glob("*.parquet"))
        if not files:
            raise FileNotFoundError(f"no .parquet files in {self.base_dir}")
        self.paths: dict[str, Path] = {}
        for file in files:
            if not _IDENT.match(file.stem):
                raise ValueError(f"unsafe table name {file.stem!r}")
            self.paths[file.stem] = file
        missing = sorted(set(self.paths) - set(primary_keys))
        if missing:
            raise ValueError(f"no primary key declared for table(s): {', '.join(missing)}")
        probe = duckdb.connect()
        try:
            self.column_types: dict[str, dict[str, str]] = {}
            for table, path in self.paths.items():
                rows = probe.execute(
                    f"DESCRIBE SELECT * FROM read_parquet({_quote_path(path)})"
                ).fetchall()
                self.column_types[table] = {r[0]: r[1] for r in rows}
        finally:
            probe.close()

    @property
    def tables(self) -> list[str]:
        return sorted(self.paths)

    def columns(self, table: str) -> list[str]:
        return list(self.column_types[table])

    def schema(self) -> dict[str, list[str]]:
        return {t: self.columns(t) for t in self.tables}

    def as_of(self, ts: datetime) -> duckdb.DuckDBPyConnection:
        """A connection whose views show every table at instant ``ts``."""
        cutoff = to_utc_naive(ts).isoformat(sep=" ", timespec="microseconds")
        con = duckdb.connect()
        if self.changes is not None:
            con.execute(
                f"CREATE VIEW __changes AS SELECT * FROM read_parquet({_quote_path(self.changes)})"
            )
        else:
            con.execute(
                "CREATE VIEW __changes AS SELECT 0::BIGINT AS seq, TIMESTAMP '1970-01-01' AS ts, "
                "''::VARCHAR AS table_name, ''::VARCHAR AS op, 0::BIGINT AS pk, "
                "''::VARCHAR AS image WHERE false"
            )
        for table in self.tables:
            pk = self.primary_keys[table]
            cols = self.column_types[table]
            typed = ", ".join(
                f"CAST(json_extract_string(image, '$.{c}') AS {t}) AS \"{c}\""
                for c, t in cols.items()
            )
            live = (
                f"SELECT * FROM __changes WHERE table_name = '{table}' "
                f"AND ts <= TIMESTAMP '{cutoff}'"
            )
            con.execute(
                f'CREATE VIEW "{table}" AS '
                f"SELECT b.* FROM read_parquet({_quote_path(self.paths[table])}) b "
                f'WHERE b."{pk}" NOT IN (SELECT pk FROM ({live})) '
                f"UNION ALL "
                f"SELECT {typed} FROM ("
                f"SELECT image, op, row_number() OVER (PARTITION BY pk ORDER BY seq DESC) AS rn "
                f"FROM ({live})"
                f") WHERE rn = 1 AND op <> 'delete'"
            )
        return con
