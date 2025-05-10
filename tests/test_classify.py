from __future__ import annotations

from importlib import resources

import pytest

from exposedrows.classify import ConfigError, load_classification, load_rules, load_subject_map


def test_shipped_classification_maps_columns_to_elements():
    c = load_classification()
    assert c.element("patients", "ssn") == "ssn"
    assert c.element("patients", "first_name") == "name"
    assert c.element("diagnoses", "description") == "diagnosis"
    assert c.element("visits", "reason") is None
    assert c.elements_of("patients", {"first_name", "last_name", "state"}) == {"name"}


def test_subject_map_resolves_diagnoses_through_visits():
    s = load_subject_map()
    assert s.primary_key("patients") == "id"
    assert s.subject_query("staff") is None
    query = s.subject_query("diagnoses")
    assert 'FROM "diagnoses" t JOIN (' in query
    assert 't."visit_id" = p.pk' in query
    assert '"patient_id" AS subject FROM "visits"' in query


def test_shipped_rules_are_element_combinations():
    rules = load_rules(None, load_classification())
    assert {r.name: r.all_of for r in rules}["name+ssn"] == ("name", "ssn")
    text = resources.files("exposedrows").joinpath("data/rules.yaml").read_text("utf-8")
    assert "not legal advice" in text


def test_unknown_elements_are_rejected(tmp_path):
    bad = tmp_path / "c.yaml"
    bad.write_text("elements: [name]\ntables:\n  t:\n    c: nope\n")
    with pytest.raises(ConfigError, match="unknown element"):
        load_classification(bad)
    rules = tmp_path / "r.yaml"
    rules.write_text("rules:\n  - name: x\n    all_of: [name, zip]\n")
    with pytest.raises(ConfigError, match="unknown element"):
        load_rules(rules, load_classification())


def test_subject_map_requires_primary_keys_and_known_parents(tmp_path):
    no_pk = tmp_path / "s.yaml"
    no_pk.write_text("tables:\n  t: {}\n")
    with pytest.raises(ConfigError, match="primary_key"):
        load_subject_map(no_pk)
    orphan = tmp_path / "o.yaml"
    orphan.write_text("tables:\n  t:\n    primary_key: id\n    via: {column: p, table: missing}\n")
    with pytest.raises(ConfigError, match="not in the map"):
        load_subject_map(orphan)
