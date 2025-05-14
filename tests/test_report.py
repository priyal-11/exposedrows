from __future__ import annotations

from conftest import utc

from exposedrows.audit import AuditEntry
from exposedrows.classify import Rule
from exposedrows.replay import StatementResult
from exposedrows.report import build_report, to_csv, to_markdown
from exposedrows.rewrite import Exactness, Plan

RULES = (Rule("name+ssn", ("name", "ssn")), Rule("name+diagnosis", ("name", "diagnosis")))


def result(number, minute, subjects, exactness=Exactness.EXACT):
    entry = AuditEntry(
        utc(2026, 3, 1, 0, minute),
        "u",
        "db",
        "1.1.1.1:1",
        "s",
        number,
        1,
        "READ",
        "SELECT",
        "SELECT 1",
        (),
    )
    plan = Plan("SELECT 1", "select", exactness, "test reason")
    r = StatementResult(entry, plan)
    r.subjects = {k: frozenset(v) for k, v in subjects.items()}
    return r


def test_a_rule_completes_across_statements_at_the_later_time():
    report = build_report(
        [result(1, 1, {7: {"ssn"}}), result(2, 5, {7: {"name"}, 8: {"name"}})], RULES
    )
    seven = next(r for r in report.subjects if r.subject == 7)
    assert seven.rules["name+ssn"].confirmed_at == utc(2026, 3, 1, 0, 5)
    assert seven.first_exposure == utc(2026, 3, 1, 0, 1)
    eight = next(r for r in report.subjects if r.subject == 8)
    assert eight.rules == {}


def test_results_are_ordered_by_time_not_by_input_order():
    report = build_report([result(2, 5, {7: {"name"}}), result(1, 1, {7: {"ssn"}})], RULES)
    assert report.subjects[0].rules["name+ssn"].confirmed_at == utc(2026, 3, 1, 0, 5)


def test_over_approximated_exposures_are_possible_not_confirmed():
    report = build_report(
        [result(1, 1, {7: {"ssn"}}), result(2, 5, {7: {"name"}}, Exactness.OVER_APPROXIMATED)],
        RULES,
    )
    record = report.subjects[0]
    assert record.rules["name+ssn"].confirmed_at is None
    assert record.rules["name+ssn"].possible_at == utc(2026, 3, 1, 0, 5)
    assert record.exactness is Exactness.OVER_APPROXIMATED
    assert report.rule_totals()["name+ssn"] == (1, 0)
    assert report.element_totals() == {"name": (1, 0), "ssn": (1, 1)}


def test_a_later_exact_statement_confirms_an_earlier_possible_exposure():
    report = build_report(
        [result(1, 1, {7: {"name"}}, Exactness.OVER_APPROXIMATED), result(2, 9, {7: {"name"}})],
        RULES,
    )
    exposure = report.subjects[0].elements["name"]
    assert exposure.first == utc(2026, 3, 1, 0, 1)
    assert exposure.certain == utc(2026, 3, 1, 0, 9)


def test_csv_is_sorted_by_subject_and_formats_times():
    report = build_report([result(1, 1, {30: {"name"}, 4: {"name", "ssn"}, 12: {"ssn"}})], RULES)
    lines = to_csv(report).splitlines()
    assert lines[0].startswith("subject_id,elements,first_exposure,exactness")
    assert [int(line.split(",")[0]) for line in lines[1:]] == [4, 12, 30]
    assert lines[1] == (
        "4,name;ssn,2026-03-01T00:01:00.000Z,exact,name+ssn@2026-03-01T00:01:00.000Z,"
    )


def test_markdown_lists_statements_totals_and_a_disclaimer():
    report = build_report([result(1, 1, {4: {"name", "ssn"}})], RULES)
    text = to_markdown(report)
    assert "| s/1 | 2026-03-01T00:01:00.000Z | exact | 1 | name,ssn | test reason |" in text
    assert "| name+ssn | name + ssn | 1 | 1 |" in text
    assert "not legal advice" in text
