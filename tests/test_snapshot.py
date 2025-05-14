from __future__ import annotations

import json
from datetime import datetime

import duckdb
import pytest
from conftest import utc, write_parquet

from exposedrows.snapshot import Snapshot


@pytest.fixture
def small(tmp_path):
    base = tmp_path / "base"
    write_parquet(
        base,
        "people",
        "id BIGINT, name VARCHAR, born DATE",
        [(1, "Ann", "2000-01-01"), (2, "Bob", "1990-05-05"), (3, "Cy", "1980-02-02")],
    )
    changes = tmp_path / "changes.parquet"
    rows = [
        (
            1,
            datetime(2026, 1, 2, 10),
            "people",
            "update",
            1,
            json.dumps({"id": 1, "name": "Anna", "born": "2000-01-01"}),
        ),
        (
            2,
            datetime(2026, 1, 3, 10),
            "people",
            "delete",
            2,
            json.dumps({"id": 2, "name": "Bob", "born": "1990-05-05"}),
        ),
        (
            3,
            datetime(2026, 1, 4, 10),
            "people",
            "insert",
            4,
            json.dumps({"id": 4, "name": "Dee", "born": "2001-03-03"}),
        ),
        (
            4,
            datetime(2026, 1, 5, 10),
            "people",
            "update",
            4,
            json.dumps({"id": 4, "name": "Dede", "born": "2001-03-03"}),
        ),
    ]
    con = duckdb.connect()
    con.execute(
        "CREATE TABLE c (seq BIGINT, ts TIMESTAMP, table_name VARCHAR, op VARCHAR, "
        "pk BIGINT, image VARCHAR)"
    )
    con.executemany("INSERT INTO c VALUES (?,?,?,?,?,?)", [list(r) for r in rows])
    con.execute(f"COPY c TO '{changes}' (FORMAT PARQUET)")
    con.close()
    return Snapshot(base, changes, {"people": "id"})


def people(snap, *when):
    con = snap.as_of(utc(*when))
    try:
        return con.execute("SELECT id, name FROM people ORDER BY id").fetchall()
    finally:
        con.close()


def test_before_any_change_equals_the_base(small):
    assert people(small, 2026, 1, 1) == [(1, "Ann"), (2, "Bob"), (3, "Cy")]


def test_update_delete_and_insert_apply_in_order(small):
    assert people(small, 2026, 1, 2, 12) == [(1, "Anna"), (2, "Bob"), (3, "Cy")]
    assert people(small, 2026, 1, 3, 12) == [(1, "Anna"), (3, "Cy")]
    assert people(small, 2026, 1, 4, 12) == [(1, "Anna"), (3, "Cy"), (4, "Dee")]
    assert people(small, 2026, 1, 6) == [(1, "Anna"), (3, "Cy"), (4, "Dede")]


def test_a_change_stamped_exactly_at_the_instant_is_included(small):
    assert people(small, 2026, 1, 3, 10) == [(1, "Anna"), (3, "Cy")]
    assert people(small, 2026, 1, 3, 9, 59) == [(1, "Anna"), (2, "Bob"), (3, "Cy")]


def test_column_types_survive_the_json_round_trip(small):
    con = small.as_of(utc(2026, 1, 6))
    try:
        types = dict(con.execute("DESCRIBE people").fetchall()[i][:2] for i in range(3))
    finally:
        con.close()
    assert types == {"id": "BIGINT", "name": "VARCHAR", "born": "DATE"}


def test_a_snapshot_without_a_change_log_is_the_base(tmp_path):
    base = tmp_path / "base"
    write_parquet(base, "people", "id BIGINT, name VARCHAR", [(1, "Ann")])
    snap = Snapshot(base, None, {"people": "id"})
    con = snap.as_of(utc(2030, 1, 1))
    assert con.execute("SELECT * FROM people").fetchall() == [(1, "Ann")]
    con.close()


def test_missing_primary_key_and_empty_directory_are_rejected(tmp_path):
    base = tmp_path / "base"
    write_parquet(base, "people", "id BIGINT", [(1,)])
    with pytest.raises(ValueError, match="no primary key"):
        Snapshot(base, None, {})
    with pytest.raises(FileNotFoundError):
        Snapshot(tmp_path / "empty", None, {})
