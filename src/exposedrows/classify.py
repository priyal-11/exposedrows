"""YAML configuration: data classification, subject map and notification rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    """A configuration file is malformed or inconsistent."""


def _load_yaml(path: Path | str | None, default_name: str) -> dict[str, Any]:
    if path is None:
        text = (resources.files("exposedrows") / "data" / default_name).read_text("utf-8")
    else:
        text = Path(path).read_text("utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ConfigError(f"{path or default_name}: expected a mapping at the top level")
    return data


@dataclass(frozen=True)
class Classification:
    """Maps (table, column) to a data element."""

    elements: tuple[str, ...]
    columns: dict[tuple[str, str], str]

    def element(self, table: str, column: str) -> str | None:
        return self.columns.get((table, column))

    def elements_of(self, table: str, columns: set[str] | frozenset[str]) -> frozenset[str]:
        found = (self.columns.get((table, c)) for c in columns)
        return frozenset(e for e in found if e is not None)


def load_classification(path: Path | str | None = None) -> Classification:
    data = _load_yaml(path, "classification.yaml")
    elements = tuple(data.get("elements") or ())
    columns: dict[tuple[str, str], str] = {}
    for table, cols in (data.get("tables") or {}).items():
        for column, element in (cols or {}).items():
            if element not in elements:
                raise ConfigError(f"{table}.{column}: unknown element {element!r}")
            columns[(table, column)] = element
    return Classification(elements=elements, columns=columns)


@dataclass(frozen=True)
class TableSpec:
    name: str
    primary_key: str
    subject: str | None = None
    via_column: str | None = None
    via_table: str | None = None


@dataclass(frozen=True)
class SubjectMap:
    """Primary keys and the resolution of each table's rows to a data subject."""

    subject_name: str
    tables: dict[str, TableSpec] = field(default_factory=dict)

    def primary_key(self, table: str) -> str:
        return self.tables[table].primary_key

    def subject_query(self, table: str, _depth: int = 0) -> str | None:
        """SQL returning (pk, subject) for every row of ``table``, or None if it has no subject."""
        spec = self.tables[table]
        if _depth > len(self.tables):
            raise ConfigError(f"subject map for {table} loops")
        if spec.subject is not None:
            return f'SELECT "{spec.primary_key}" AS pk, "{spec.subject}" AS subject FROM "{table}"'
        if spec.via_table is not None and spec.via_column is not None:
            parent = self.subject_query(spec.via_table, _depth + 1)
            if parent is None:
                return None
            return (
                f'SELECT t."{spec.primary_key}" AS pk, p.subject AS subject FROM "{table}" t '
                f'JOIN ({parent}) p ON t."{spec.via_column}" = p.pk'
            )
        return None


def load_subject_map(path: Path | str | None = None) -> SubjectMap:
    data = _load_yaml(path, "subjects.yaml")
    tables: dict[str, TableSpec] = {}
    for name, body in (data.get("tables") or {}).items():
        body = body or {}
        if "primary_key" not in body:
            raise ConfigError(f"{name}: primary_key is required")
        via = body.get("via") or {}
        tables[name] = TableSpec(
            name=name,
            primary_key=body["primary_key"],
            subject=body.get("subject"),
            via_column=via.get("column"),
            via_table=via.get("table"),
        )
    for spec in tables.values():
        if spec.via_table is not None and spec.via_table not in tables:
            raise ConfigError(f"{spec.name}: via table {spec.via_table!r} is not in the map")
    return SubjectMap(subject_name=str(data.get("subject", "subject")), tables=tables)


@dataclass(frozen=True)
class Rule:
    name: str
    all_of: tuple[str, ...]
    description: str = ""


def load_rules(path: Path | str | None = None, classification: Classification | None = None):
    data = _load_yaml(path, "rules.yaml")
    rules = []
    for item in data.get("rules") or []:
        all_of = tuple(item["all_of"])
        if classification is not None:
            for element in all_of:
                if element not in classification.elements:
                    raise ConfigError(f"rule {item['name']}: unknown element {element!r}")
        rules.append(
            Rule(name=item["name"], all_of=all_of, description=item.get("description", ""))
        )
    return tuple(rules)
