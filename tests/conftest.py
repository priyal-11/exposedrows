from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import duckdb
import pytest

from exposedrows.audit import parse_audit, select_attacker
from exposedrows.classify import load_classification, load_rules, load_subject_map
from exposedrows.replay import scope_statements
from exposedrows.snapshot import Snapshot
from exposedrows.synth import generate


@pytest.fixture(scope="session")
def dataset(tmp_path_factory):
    return generate(tmp_path_factory.mktemp("synthetic"))


@pytest.fixture(scope="session")
def config():
    classification = load_classification()
    return classification, load_subject_map(), load_rules(None, classification)


@pytest.fixture(scope="session")
def snapshot(dataset, config):
    _, subjects, _ = config
    keys = {name: spec.primary_key for name, spec in subjects.tables.items()}
    return Snapshot(dataset.snapshot_dir, dataset.changes, keys)


@pytest.fixture(scope="session")
def attacker(dataset):
    return select_attacker(
        parse_audit(dataset.audit), sessions=[dataset.truth["attacker"]["session"]]
    )


@pytest.fixture(scope="session")
def results(attacker, snapshot, config):
    classification, subjects, _ = config
    return scope_statements(attacker, snapshot, subjects, classification)


@pytest.fixture(scope="session")
def by_number(results):
    """Statement results keyed by their position (1-15) in the attacker session."""
    return {r.entry.statement_number: r for r in results}


def write_parquet(directory: Path, name: str, ddl: str, rows: list[tuple]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute(f"CREATE TABLE {name} ({ddl})")
    if rows:
        marks = ", ".join("?" for _ in rows[0])
        con.executemany(f"INSERT INTO {name} VALUES ({marks})", [list(r) for r in rows])
    con.execute(f"COPY {name} TO '{directory / (name + '.parquet')}' (FORMAT PARQUET)")
    con.close()


def utc(*parts: int) -> datetime:
    return datetime(*parts, tzinfo=UTC)
