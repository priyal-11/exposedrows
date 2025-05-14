"""The rewrite adds key columns and changes nothing else."""

from __future__ import annotations

import random
from collections import Counter
from datetime import UTC, datetime

import pytest
import sqlglot
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from exposedrows.audit import parse_audit
from exposedrows.replay import replay_plan
from exposedrows.rewrite import analyze
from exposedrows.synth import APP_USER, ATTACK_SESSION, STATES


@pytest.fixture(scope="module")
def end_of_log(snapshot):
    con = snapshot.as_of(datetime(2026, 4, 1, tzinfo=UTC))
    yield con
    con.close()


def run(con, sql):
    return con.execute(sqlglot.transpile(sql, read="postgres", write="duckdb")[0]).fetchall()


def test_fifty_seeded_application_queries_return_the_same_rows_once_keys_are_dropped(
    dataset, snapshot, config, end_of_log
):
    classification, subjects, _ = config
    selects = [
        e
        for e in parse_audit(dataset.audit)
        if e.user == APP_USER and e.session_id != ATTACK_SESSION and e.command == "SELECT"
    ]
    chosen = random.Random(7).sample(selects, 50)
    checked = 0
    for entry in chosen:
        plan = analyze(entry.sql, snapshot.schema(), subjects, classification)
        assert plan.kind in ("select", "none"), entry.sql
        if plan.kind == "none":
            continue
        original = run(end_of_log, entry.sql)
        width = len(plan.lineage)
        rewritten = run(end_of_log, plan.rewritten_sql)
        assert Counter(r[:width] for r in rewritten) == Counter(original), entry.sql
        if " ORDER BY " in entry.sql:
            assert [r[:width] for r in rewritten] == original, entry.sql
        checked += 1
    assert checked >= 40


def test_application_queries_are_planned_without_fallbacks(dataset, snapshot, config):
    classification, subjects, _ = config
    templates = {}
    for e in parse_audit(dataset.audit):
        if e.user == APP_USER and e.session_id != ATTACK_SESSION and e.command == "SELECT":
            templates.setdefault(e.statement, e)
    assert len(templates) == 13
    kinds = Counter(
        analyze(e.sql, snapshot.schema(), subjects, classification).kind for e in templates.values()
    )
    assert kinds == {"select": 12, "none": 1}


@settings(
    max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(
    state=st.sampled_from(STATES),
    low=st.integers(1, 4000),
    width=st.integers(1, 600),
    limit=st.one_of(st.none(), st.integers(1, 80)),
    ordered=st.booleans(),
    joined=st.booleans(),
)
def test_replay_never_misses_a_returned_subject(
    state, low, width, limit, ordered, joined, snapshot, config, end_of_log
):
    classification, subjects, _ = config
    source = "patients p JOIN visits v ON v.patient_id = p.id" if joined else "patients p"
    where = f"p.state = '{state}' AND p.id BETWEEN {low} AND {low + width}"
    tail = (" ORDER BY p.id" + (", v.id" if joined else "") if ordered else "") + (
        f" LIMIT {limit}" if limit else ""
    )
    attacker_sql = f"SELECT p.last_name FROM {source} WHERE {where}{tail}"
    truth_sql = f"SELECT p.id FROM {source} WHERE {where}{tail}"
    returned = {row[0] for row in run(end_of_log, truth_sql)}
    plan = analyze(attacker_sql, snapshot.schema(), subjects, classification)
    exposed, _ = replay_plan(plan, end_of_log, subjects, classification)
    assert returned <= set(exposed)
    if plan.exactness.value == "exact":
        assert returned == set(exposed)
