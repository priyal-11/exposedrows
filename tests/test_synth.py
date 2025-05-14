from __future__ import annotations

import duckdb

from exposedrows.audit import parse_audit
from exposedrows.synth import ATTACK_SESSION, generate


def count(path, table):
    con = duckdb.connect()
    return con.execute(
        f"SELECT count(*) FROM read_parquet('{path / (table + '.parquet')}')"
    ).fetchone()[0]


def test_table_sizes_and_change_volume_match_the_spec(dataset):
    sizes = {t: count(dataset.snapshot_dir, t) for t in
             ("patients", "visits", "diagnoses", "insurance", "staff")}  # fmt: skip
    assert sizes == {"patients": 5000, "visits": 20000, "diagnoses": 8000, "insurance": 5000,
                     "staff": 120}  # fmt: skip
    con = duckdb.connect()
    changes = con.execute(f"SELECT count(*) FROM read_parquet('{dataset.changes}')").fetchone()[0]
    assert 2500 <= changes <= 3500


def test_audit_log_has_application_traffic_and_one_attacker_session(dataset):
    entries = list(parse_audit(dataset.audit))
    attacker = [e for e in entries if e.session_id == ATTACK_SESSION]
    assert len(entries) - len(attacker) == 8000
    assert len(attacker) == 15
    assert {e.client_host for e in attacker} == {"203.0.113.77"}
    assert not any(e.client_host == "203.0.113.77" for e in entries if e not in attacker)


def test_special_patients_are_returned_only_by_the_ssn_and_name_statements(dataset):
    special = set(range(1200, 1350))
    touching = {
        int(sid.rsplit("/", 1)[1])
        for sid, t in dataset.truth["statements"].items()
        if special & set(t["subjects"])
    }
    # statement 5 is COPY insurance, which returns every row of the table
    assert touching == {4, 5, 8}


def test_generation_is_deterministic(tmp_path):
    a = generate(tmp_path / "a", app_statements=300)
    b = generate(tmp_path / "b", app_statements=300)
    assert a.audit.read_bytes() == b.audit.read_bytes()
    assert a.truth_path.read_bytes() == b.truth_path.read_bytes()
    assert a.truth["inserted_after_attack"] == b.truth["inserted_after_attack"]
    c = generate(tmp_path / "c", seed=5, app_statements=300)
    assert c.audit.read_bytes() != a.audit.read_bytes()
