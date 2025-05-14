from __future__ import annotations

import pytest

from exposedrows.classify import load_classification, load_subject_map
from exposedrows.rewrite import Exactness, analyze

SCHEMA = {
    "patients": ["id", "first_name", "last_name", "ssn", "email", "state"],
    "visits": ["id", "patient_id", "visit_date", "reason"],
    "diagnoses": ["id", "visit_id", "code", "description"],
    "insurance": ["id", "patient_id", "payer", "member_id"],
    "staff": ["id", "name", "role"],
}
SUBJECTS = load_subject_map()
CLASSIFICATION = load_classification()


def plan(sql):
    return analyze(sql, SCHEMA, SUBJECTS, CLASSIFICATION)


def keyed(p):
    return sorted((b.table, b.kind) for b in p.bindings)


def test_single_table_projects_its_primary_key():
    p = plan("SELECT first_name FROM patients WHERE state = 'OH'")
    assert (p.kind, p.exactness) == ("select", Exactness.EXACT)
    assert keyed(p) == [("patients", "pk")]
    assert p.rewritten_sql.endswith("WHERE patients.state = 'OH'")
    assert "patients.id AS __k0" in p.rewritten_sql


def test_join_projects_a_key_per_table_that_reaches_the_output():
    p = plan(
        "SELECT p.last_name, d.description FROM patients p JOIN visits v ON v.patient_id = p.id "
        "JOIN diagnoses d ON d.visit_id = v.id"
    )
    # visits contributes no output column, so its key is not needed
    assert keyed(p) == [("diagnoses", "pk"), ("patients", "pk")]
    assert p.exactness is Exactness.EXACT


def test_keys_are_pulled_through_a_cte():
    p = plan(
        "WITH recent AS (SELECT id, patient_id, visit_date FROM visits WHERE reason = 'x') "
        "SELECT p.last_name, r.visit_date FROM patients p JOIN recent r ON r.patient_id = p.id"
    )
    assert p.exactness is Exactness.EXACT
    assert keyed(p) == [("patients", "pk"), ("visits", "pk")]
    assert "r.__k" in p.rewritten_sql


def test_keys_are_pulled_through_a_derived_table():
    p = plan("SELECT t.last_name FROM (SELECT id, last_name FROM patients) t")
    assert p.exactness is Exactness.EXACT
    assert keyed(p) == [("patients", "pk")]


def test_distinct_in_a_derived_table_falls_back():
    p = plan("SELECT t.ssn FROM (SELECT DISTINCT ssn FROM patients) t")
    assert (p.kind, p.exactness) == ("fallback", Exactness.OVER_APPROXIMATED)
    assert p.tables == {"patients": frozenset({"ssn"})}


def test_in_and_exists_subqueries_are_supported_and_exact():
    p = plan("SELECT email FROM patients WHERE id IN (SELECT patient_id FROM visits)")
    assert p.exactness is Exactness.EXACT and keyed(p) == [("patients", "pk")]
    p = plan(
        "SELECT p.email FROM patients p WHERE EXISTS "
        "(SELECT 1 FROM insurance i WHERE i.patient_id = p.id)"
    )
    assert p.exactness is Exactness.EXACT and keyed(p) == [("patients", "pk")]


def test_total_order_limit_and_offset_stay_exact_and_are_kept():
    p = plan("SELECT first_name FROM patients ORDER BY id LIMIT 10 OFFSET 5")
    assert p.exactness is Exactness.EXACT
    assert "LIMIT 10 OFFSET 5" in p.rewritten_sql


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        ("SELECT first_name FROM patients LIMIT 5", "LIMIT without ORDER BY"),
        (
            "SELECT first_name FROM patients ORDER BY state LIMIT 5",
            "LIMIT with non-unique ORDER BY",
        ),
        (
            "SELECT first_name FROM patients ORDER BY state OFFSET 5",
            "OFFSET with non-unique ORDER BY",
        ),
    ],
)
def test_limit_without_a_total_order_is_replayed_without_the_limit(sql, reason):
    p = plan(sql)
    assert p.kind == "select" and p.exactness is Exactness.OVER_APPROXIMATED
    assert p.reason == reason
    assert "LIMIT" not in p.rewritten_sql and "OFFSET" not in p.rewritten_sql


def test_the_explain_text_names_the_reason():
    assert plan("SELECT first_name FROM patients LIMIT 5").described == (
        "over-approximated: LIMIT without ORDER BY"
    )


def test_limit_in_a_subquery_without_order_falls_back():
    p = plan("SELECT x.first_name FROM (SELECT * FROM patients LIMIT 3) x")
    assert p.kind == "fallback"
    assert p.reason == "LIMIT without ORDER BY in a subquery"


def test_volatile_functions_fall_back_to_all_rows_of_the_referenced_columns():
    p = plan("SELECT id, ssn FROM patients ORDER BY random() LIMIT 3")
    assert p.kind == "fallback" and p.reason == "volatile function random()"
    assert p.tables == {"patients": frozenset({"id", "ssn"})}


def test_unsupported_syntax_falls_back_to_the_referenced_tables():
    p = plan("SELECT last_name FROM patients UNION SELECT name FROM staff")
    assert p.kind == "fallback" and p.reason.startswith("unsupported syntax")
    assert set(p.tables) == {"patients", "staff"}
    p = plan("SELECT FROM WHERE ((")
    assert p.kind == "fallback" and set(p.tables) == set(SCHEMA)


def test_aggregates_without_group_keys_identify_nobody():
    p = plan("SELECT count(*) FROM patients")
    assert (p.kind, p.exactness) == ("none", Exactness.NON_IDENTIFYING)
    p = plan("SELECT state, count(*) FROM patients GROUP BY state")
    assert p.exactness is Exactness.NON_IDENTIFYING


def test_group_by_subject_or_primary_key_identifies_subjects():
    p = plan("SELECT patient_id, count(*) FROM visits GROUP BY patient_id")
    assert p.exactness is Exactness.EXACT and keyed(p) == [("visits", "subject")]
    p = plan(
        "SELECT p.id, p.last_name, count(v.id) FROM patients p JOIN visits v "
        "ON v.patient_id = p.id GROUP BY p.id, p.last_name"
    )
    assert p.exactness is Exactness.EXACT and keyed(p) == [("patients", "pk")]


def test_sensitive_column_not_identified_by_group_by_falls_back():
    p = plan(
        "SELECT p.id, max(d.description) FROM patients p JOIN visits v ON v.patient_id = p.id "
        "JOIN diagnoses d ON d.visit_id = v.id GROUP BY p.id"
    )
    assert p.kind == "fallback"
    assert "diagnoses rows are not identified" in p.reason


def test_copy_table_exposes_the_whole_table_and_copy_query_is_planned_as_a_select():
    p = plan("COPY insurance TO STDOUT")
    assert (p.kind, p.exactness) == ("copy", Exactness.EXACT)
    assert p.tables == {"insurance": frozenset(SCHEMA["insurance"])}
    p = plan("COPY (SELECT ssn FROM patients WHERE state = 'OH') TO STDOUT")
    assert p.kind == "select" and keyed(p) == [("patients", "pk")]


def test_statements_that_return_no_rows_expose_nothing():
    assert plan("INSERT INTO visits (patient_id) VALUES (1)").kind == "none"
    assert plan("UPDATE patients SET email = 'x' WHERE id = 1").kind == "none"
    p = plan("DELETE FROM patients WHERE id = 1 RETURNING ssn")
    assert p.kind == "fallback" and p.reason == "RETURNING clause is not replayed"


def test_lineage_maps_output_columns_to_base_columns():
    p = plan(
        "WITH r AS (SELECT patient_id AS pid, visit_date FROM visits) "
        "SELECT p.last_name, upper(p.first_name) || r.visit_date AS tag FROM patients p "
        "JOIN r ON r.pid = p.id"
    )
    by_name = {c.name: c for c in p.lineage}
    assert [(s.table, s.column) for s in by_name["last_name"].sources] == [
        ("patients", "last_name")
    ]
    assert not by_name["last_name"].derived
    assert by_name["tag"].derived
    assert {(s.table, s.column) for s in by_name["tag"].sources} == {
        ("patients", "first_name"),
        ("visits", "visit_date"),
    }


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT ssn, count(*) FROM patients GROUP BY ssn",
        "SELECT last_name, count(*) FROM patients GROUP BY last_name",
        "SELECT max(ssn) FROM patients",
        "SELECT min(last_name) AS m FROM patients",
    ],
)
def test_aggregates_that_output_classified_values_are_over_approximated(sql):
    p = plan(sql)
    assert (p.kind, p.exactness) == ("fallback", Exactness.OVER_APPROXIMATED)
    assert set(p.tables) == {"patients"}


def test_aggregates_that_only_count_classified_columns_stay_non_identifying():
    for sql in (
        "SELECT count(ssn) FROM patients",
        "SELECT state, count(ssn) FROM patients GROUP BY state",
    ):
        assert plan(sql).exactness is Exactness.NON_IDENTIFYING
