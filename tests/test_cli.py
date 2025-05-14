from __future__ import annotations

import re

import pytest

from exposedrows.cli import main

LIMIT_ONLY = "65fc1a2b.3f9d/9"


def squash(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"\s+", " ", text).strip()


@pytest.fixture
def inputs(dataset):
    return [
        "--audit", str(dataset.audit),
        "--snapshot", str(dataset.snapshot_dir),
        "--changes", str(dataset.changes),
        "--session", dataset.truth["attacker"]["session"],
    ]  # fmt: skip


def test_explain_prints_the_over_approximation_reason(inputs, capsys):
    assert main(["explain", LIMIT_ONLY, *inputs]) == 0
    out = squash(capsys.readouterr().out)
    assert "over-approximated: LIMIT without ORDER BY" in out
    assert "rewritten sql:" in out
    assert "lineage: first_name <- patients.first_name" in out
    assert "LIMIT 50" not in out.split("rewritten sql:")[1]


def test_explain_shows_whole_table_replay_for_copy(inputs, capsys):
    assert main(["explain", "65fc1a2b.3f9d/5", *inputs]) == 0
    out = squash(capsys.readouterr().out)
    assert "exact: COPY insurance TO STDOUT exposes the whole table" in out
    assert "replayed as all rows of: insurance(id, member_id, patient_id, payer)" in out


def test_explain_unknown_statement_is_a_usage_error(inputs, capsys):
    assert main(["explain", "nope/1", *inputs]) == 2
    assert "statement 'nope/1' not found" in capsys.readouterr().err


def test_scope_requires_an_attacker_selection(dataset, capsys):
    code = main(["scope", "--audit", str(dataset.audit), "--snapshot", str(dataset.snapshot_dir)])
    assert code == 2
    assert "give at least one of --session" in capsys.readouterr().err


def test_scope_prints_statements_and_totals_and_writes_reports(inputs, tmp_path, capsys):
    csv_path, md_path = tmp_path / "r.csv", tmp_path / "r.md"
    assert main(["scope", *inputs, "--csv", str(csv_path), "--markdown", str(md_path)]) == 0
    out = squash(capsys.readouterr().out)
    assert "65fc1a2b.3f9d/1 02:00:10 exact 500 address,dob,email,name,ssn" in out
    assert "65fc1a2b.3f9d/2 02:02:30 non-identifying 0 -" in out
    assert "name+ssn 1138 1138" in out
    assert md_path.read_text().startswith("# Breach scope report")
    assert csv_path.read_text().startswith("subject_id,elements,")


def test_the_csv_is_sorted_by_patient_id_and_identical_across_runs(inputs, tmp_path, capsys):
    first, second = tmp_path / "a.csv", tmp_path / "b.csv"
    assert main(["scope", *inputs, "--csv", str(first)]) == 0
    assert main(["scope", *inputs, "--csv", str(second)]) == 0
    capsys.readouterr()
    assert first.read_bytes() == second.read_bytes()
    ids = [int(line.split(",")[0]) for line in first.read_text().splitlines()[1:]]
    assert ids == sorted(ids) and len(ids) == len(set(ids)) > 1000


def test_selecting_by_client_address_finds_the_same_statements(dataset, tmp_path, capsys):
    base = ["scope", "--audit", str(dataset.audit), "--snapshot", str(dataset.snapshot_dir),
            "--changes", str(dataset.changes)]  # fmt: skip
    assert main([*base, "--client", "203.0.113.77"]) == 0
    by_client = squash(capsys.readouterr().out)
    assert main([*base, "--session", dataset.truth["attacker"]["session"]]) == 0
    assert by_client == squash(capsys.readouterr().out)


def test_demo_replays_the_synthetic_breach_and_checks_it(capsys):
    assert main(["demo"]) == 0
    out = squash(capsys.readouterr().out)
    assert "ground truth check: 15 statements" in out
    assert "name+ssn 1138 1138" in out
