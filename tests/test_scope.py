"""The one-sided guarantee and the injected patterns, checked against generator ground truth."""

from __future__ import annotations

from datetime import UTC, datetime

import duckdb

from exposedrows.replay import scope_statements
from exposedrows.report import build_report
from exposedrows.rewrite import Exactness
from exposedrows.verify import check_against_truth

OHIO, COUNT, JOIN, SSN_ONLY, COPY, GROUP_VISITS, CTE, NAMES, LIMIT_ONLY = 1, 2, 3, 4, 5, 6, 7, 8, 9
RANDOM_ORDER, CALIFORNIA = 13, 15


def truth_of(dataset, result):
    return dataset.truth["statements"][result.entry.id]


def test_the_attacker_session_has_fifteen_statements(attacker):
    assert len(attacker) == 15
    assert [e.statement_number for e in attacker] == list(range(1, 16))


def test_reported_subjects_contain_everything_returned_and_equal_it_when_exact(results, dataset):
    assert check_against_truth(results, dataset.truth) == []
    exact = [r for r in results if r.exactness is Exactness.EXACT]
    assert len(exact) >= 11
    for r in results:
        wanted = set(truth_of(dataset, r)["subjects"])
        got = set(r.subjects)
        if r.exactness is Exactness.OVER_APPROXIMATED:
            assert got >= wanted and got != wanted, r.entry.id
        else:
            assert got == wanted, r.entry.id


def test_primary_keys_match_ground_truth_per_table(results, dataset):
    for r in results:
        for table, keys in truth_of(dataset, r)["keys"].items():
            got = set(r.keys.get(table, ()))
            if r.exactness is Exactness.EXACT:
                assert got == set(keys), (r.entry.id, table)
            else:
                assert got >= set(keys), (r.entry.id, table)


def test_over_approximated_statements_are_flagged_with_a_reason(by_number):
    flagged = {n for n, r in by_number.items() if r.exactness is Exactness.OVER_APPROXIMATED}
    assert flagged == {LIMIT_ONLY, RANDOM_ORDER}
    assert by_number[LIMIT_ONLY].plan.reason == "LIMIT without ORDER BY"
    assert by_number[RANDOM_ORDER].plan.reason == "volatile function random()"


def test_count_star_contributes_no_subjects_but_group_by_patient_id_does(by_number, dataset):
    assert by_number[COUNT].exactness is Exactness.NON_IDENTIFYING
    assert by_number[COUNT].subjects == {}
    grouped = by_number[GROUP_VISITS]
    assert len(grouped.subjects) > 4000
    assert set(grouped.subjects) == set(truth_of(dataset, grouped)["subjects"])
    assert grouped.elements == frozenset()


def test_ohio_statement_exposes_the_first_500_ohio_patients_as_of_its_own_time(by_number, snapshot):
    ohio = by_number[OHIO]
    query = "SELECT id FROM patients WHERE state = 'OH' ORDER BY id LIMIT 500"
    at_the_time = snapshot.as_of(ohio.entry.log_time)
    at_the_end = snapshot.as_of(datetime(2026, 4, 1, tzinfo=UTC))
    then = [r[0] for r in at_the_time.execute(query).fetchall()]
    now = [r[0] for r in at_the_end.execute(query).fetchall()]
    assert set(ohio.subjects) == set(then)
    assert len(then) == 500
    assert set(then) != set(now)
    assert set(then) - set(now), "patients deleted or moved out of Ohio after the statement"
    assert set(now) - set(then), "patients moved into Ohio after the statement"


def test_patients_inserted_after_the_attack_are_never_exposed(results, dataset):
    inserted = set(dataset.truth["inserted_after_attack"])
    assert len(inserted) == 30
    for r in results:
        assert not inserted & set(r.subjects), r.entry.id
        assert not inserted & set(r.keys.get("patients", ())), r.entry.id


def test_ssns_updated_after_the_attack_are_still_reported(by_number, results, dataset, config):
    updated = set(dataset.truth["ssn_updated_after_attack"])
    assert len(updated) == 12
    assert updated <= set(by_number[CALIFORNIA].subjects)
    report = build_report(results, config[2])
    records = {r.subject: r for r in report.subjects}
    for pid in updated:
        assert "ssn" in records[pid].elements
        assert records[pid].elements["ssn"].certain is not None


def test_ssn_only_statement_alone_completes_no_name_ssn_rule(by_number, config):
    report = build_report([by_number[SSN_ONLY]], config[2])
    assert len(report.subjects) == 100
    assert all("name+ssn" not in r.rules for r in report.subjects)
    assert all(set(r.elements) == {"ssn"} for r in report.subjects)


def test_name_ssn_completes_for_1250_to_1299_at_the_name_query_time(by_number, results, config):
    report = build_report(results, config[2])
    records = {r.subject: r for r in report.subjects}
    when = by_number[NAMES].entry.log_time
    for pid in range(1250, 1300):
        hit = records[pid].rules["name+ssn"]
        assert hit.confirmed_at == when and hit.possible_at == when
        assert records[pid].elements["ssn"].first == by_number[SSN_ONLY].entry.log_time
    for pid in range(1200, 1250):
        assert "name+ssn" not in records[pid].rules
        assert "name" not in records[pid].elements
    for pid in range(1300, 1350):
        assert "name+ssn" not in records[pid].rules
        assert "ssn" not in records[pid].elements


def test_copy_exposes_every_insurance_row_present_then_and_no_later_row(by_number, dataset):
    copy = by_number[COPY]
    con = duckdb.connect()
    changes = f"read_parquet('{dataset.changes}')"
    cutoff = copy.entry.log_time.replace(tzinfo=None).isoformat(sep=" ")
    base = con.execute(
        f"SELECT count(*) FROM read_parquet('{dataset.snapshot_dir / 'insurance.parquet'}')"
    ).fetchone()[0]
    inserted = con.execute(
        f"SELECT count(*) FROM {changes} WHERE table_name = 'insurance' AND op = 'insert' "
        f"AND ts <= TIMESTAMP '{cutoff}'"
    ).fetchone()[0]
    deleted = con.execute(
        f"SELECT count(*) FROM {changes} WHERE table_name = 'insurance' AND op = 'delete' "
        f"AND ts <= TIMESTAMP '{cutoff}'"
    ).fetchone()[0]
    later = {
        r[0]
        for r in con.execute(
            f"SELECT pk FROM {changes} WHERE table_name = 'insurance' AND op = 'insert' "
            f"AND ts > TIMESTAMP '{cutoff}'"
        ).fetchall()
    }
    assert later
    assert len(copy.keys["insurance"]) == base + inserted - deleted
    assert not later & set(copy.keys["insurance"])
    assert copy.exactness is Exactness.EXACT


def test_cte_and_join_statements_report_keys_in_every_projected_table(by_number):
    assert set(by_number[CTE].keys) == {"patients", "visits"}
    assert set(by_number[JOIN].keys) == {"patients", "visits", "diagnoses"}
    assert by_number[JOIN].elements == {"name", "diagnosis"}


def test_diagnosis_rows_resolve_to_their_patient_through_visits(by_number, dataset):
    joined = by_number[JOIN]
    assert set(joined.subjects) == set(truth_of(dataset, joined)["subjects"])


def _entry(sql, params=()):
    from exposedrows.audit import AuditEntry

    return AuditEntry(
        log_time=datetime(2026, 1, 1, tzinfo=UTC), user="u", database="d", client="c",
        session_id="s", statement_number=1, substatement_number=1, klass="READ",
        command="SELECT", statement=sql, params=params,
    )  # fmt: skip


def test_a_replay_error_degrades_to_over_approximated_instead_of_aborting(snapshot, config):
    classification, subjects, _ = config
    entry = _entry("SELECT first_name FROM patients WHERE ssn = $1", ("123456789",))
    # the digit-only value is inserted as a number, which DuckDB cannot compare with the text ssn
    (result,) = scope_statements([entry], snapshot, subjects, classification)
    assert result.exactness is Exactness.OVER_APPROXIMATED
    assert result.plan.reason.startswith("replay failed")
    assert result.plan.tables["patients"]
    assert len(result.keys["patients"]) == len(
        snapshot.as_of(entry.log_time).execute("SELECT id FROM patients").fetchall()
    )
    assert result.subjects


def test_a_statement_duckdb_rejects_degrades_to_over_approximated(snapshot, config):
    classification, subjects, _ = config
    entry = _entry("SELECT first_name FROM patients WHERE no_such_function(id) = 1")
    (result,) = scope_statements([entry], snapshot, subjects, classification)
    assert result.exactness is Exactness.OVER_APPROXIMATED
    assert result.plan.reason.startswith("replay failed")
    assert result.subjects
