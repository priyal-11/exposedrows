"""Per-subject exposure report: elements, first exposure, exactness and rule completion."""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from exposedrows.classify import Rule
from exposedrows.replay import StatementResult
from exposedrows.rewrite import Exactness


def fmt_time(ts: datetime) -> str:
    utc = ts.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


@dataclass
class ElementExposure:
    first: datetime
    certain: datetime | None = None


@dataclass
class RuleHit:
    possible_at: datetime
    confirmed_at: datetime | None


@dataclass
class SubjectRecord:
    subject: int
    elements: dict[str, ElementExposure] = field(default_factory=dict)
    rules: dict[str, RuleHit] = field(default_factory=dict)

    @property
    def first_exposure(self) -> datetime:
        return min(e.first for e in self.elements.values())

    @property
    def exactness(self) -> Exactness:
        confirmed = all(e.certain is not None for e in self.elements.values())
        return Exactness.EXACT if confirmed else Exactness.OVER_APPROXIMATED


@dataclass
class Report:
    results: list[StatementResult]
    subjects: list[SubjectRecord]
    rules: tuple[Rule, ...]

    def element_totals(self) -> dict[str, tuple[int, int]]:
        """element -> (subjects possibly exposed, subjects with a confirmed exposure)."""
        totals: dict[str, list[int]] = {}
        for record in self.subjects:
            for element, exposure in record.elements.items():
                bucket = totals.setdefault(element, [0, 0])
                bucket[0] += 1
                bucket[1] += exposure.certain is not None
        return {e: (a, b) for e, (a, b) in sorted(totals.items())}

    def rule_totals(self) -> dict[str, tuple[int, int]]:
        """rule -> (subjects whose combination may be complete, confirmed complete)."""
        totals = {rule.name: [0, 0] for rule in self.rules}
        for record in self.subjects:
            for name, hit in record.rules.items():
                totals[name][0] += 1
                totals[name][1] += hit.confirmed_at is not None
        return {name: (a, b) for name, (a, b) in totals.items()}


def build_report(results: Sequence[StatementResult], rules: Sequence[Rule]) -> Report:
    records: dict[int, SubjectRecord] = {}
    for result in sorted(results, key=lambda r: (r.entry.log_time, r.entry.id)):
        certain = result.exactness == Exactness.EXACT
        when = result.entry.log_time
        for subject, elements in result.subjects.items():
            for element in elements:
                record = records.setdefault(subject, SubjectRecord(subject))
                exposure = record.elements.get(element)
                if exposure is None:
                    exposure = record.elements[element] = ElementExposure(first=when)
                exposure.first = min(exposure.first, when)
                if certain and (exposure.certain is None or when < exposure.certain):
                    exposure.certain = when
    for record in records.values():
        for rule in rules:
            if not all(e in record.elements for e in rule.all_of):
                continue
            possible = max(record.elements[e].first for e in rule.all_of)
            certain_times = [record.elements[e].certain for e in rule.all_of]
            confirmed = None if None in certain_times else max(certain_times)  # type: ignore[type-var]
            record.rules[rule.name] = RuleHit(possible, confirmed)
    ordered = [records[s] for s in sorted(records)]
    return Report(results=list(results), subjects=ordered, rules=tuple(rules))


CSV_HEADER = (
    "subject_id", "elements", "first_exposure", "exactness", "rules_confirmed", "rules_possible",
)  # fmt: skip


def to_csv(report: Report) -> str:
    """One row per subject with at least one classified element, sorted by subject id."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_HEADER)
    for record in report.subjects:
        confirmed = [
            f"{r.name}@{fmt_time(record.rules[r.name].confirmed_at)}"  # type: ignore[arg-type]
            for r in report.rules
            if r.name in record.rules and record.rules[r.name].confirmed_at is not None
        ]
        possible = [
            f"{r.name}@{fmt_time(record.rules[r.name].possible_at)}"
            for r in report.rules
            if r.name in record.rules and record.rules[r.name].confirmed_at is None
        ]
        writer.writerow(
            [
                record.subject,
                ";".join(sorted(record.elements)),
                fmt_time(record.first_exposure),
                record.exactness.value,
                ";".join(confirmed),
                ";".join(possible),
            ]
        )
    return out.getvalue()


def _clock(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%H:%M:%S")


def statement_rows(results: Sequence[StatementResult]) -> list[tuple[str, str, str, str, str]]:
    return [
        (
            r.entry.id,
            _clock(r.entry.log_time),
            r.exactness.value,
            str(len(r.subjects)),
            ",".join(sorted(r.elements)) or "-",
        )
        for r in results
    ]


def _table(header: Sequence[str], rows: Sequence[Sequence[str]], right: Sequence[int] = ()) -> str:
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows, strict=True)]

    def line(cells: Sequence[str]) -> str:
        parts = [
            str(c).rjust(w) if i in right else str(c).ljust(w)
            for i, (c, w) in enumerate(zip(cells, widths, strict=True))
        ]
        return "  ".join(parts).rstrip()

    return "\n".join([line(header), line(["-" * w for w in widths]), *(line(r) for r in rows)])


def format_statements(results: Sequence[StatementResult]) -> str:
    header = ("statement", "time", "exactness", "subjects", "elements")
    return _table(header, statement_rows(results), right=(3,))


def format_totals(report: Report) -> str:
    elements = [
        (name, str(possible), str(sure))
        for name, (possible, sure) in report.element_totals().items()
    ]
    rules = [
        (name, str(possible), str(sure)) for name, (possible, sure) in report.rule_totals().items()
    ]
    return (
        _table(("element", "subjects", "confirmed"), elements, right=(1, 2))
        + "\n\n"
        + _table(("rule", "subjects", "confirmed"), rules, right=(1, 2))
    )


def to_markdown(report: Report, max_subjects: int = 25) -> str:
    lines = ["# Breach scope report", ""]
    lines.append(
        f"{len(report.results)} attacker statements replayed; "
        f"{len(report.subjects)} subjects with at least one classified element exposed."
    )
    lines += [
        "",
        "`exact` statements returned exactly these rows. `over-approximated` statements may have "
        "returned fewer rows than listed. `non-identifying` statements exposed no subject.",
        "",
        "## Statements",
        "",
        "| Statement | Time (UTC) | Exactness | Subjects | Elements | Reason |",
        "| --- | --- | --- | ---: | --- | --- |",
    ]
    for r in report.results:
        lines.append(
            f"| {r.entry.id} | {fmt_time(r.entry.log_time)} | {r.exactness.value} "
            f"| {len(r.subjects)} | {','.join(sorted(r.elements)) or '-'} | {r.plan.reason} |"
        )
    lines += [
        "",
        "## Elements exposed",
        "",
        "| Element | Subjects | Confirmed |",
        "| --- | ---: | ---: |",
    ]
    for name, (possible, sure) in report.element_totals().items():
        lines.append(f"| {name} | {possible} | {sure} |")
    lines += [
        "",
        "## Notification rules",
        "",
        "Sample rules, not legal advice.",
        "",
        "| Rule | Elements | Subjects | Confirmed |",
        "| --- | --- | ---: | ---: |",
    ]
    totals = report.rule_totals()
    for rule in report.rules:
        possible, sure = totals[rule.name]
        lines.append(f"| {rule.name} | {' + '.join(rule.all_of)} | {possible} | {sure} |")
    lines += [
        "",
        f"## Subjects (first {min(max_subjects, len(report.subjects))} of {len(report.subjects)})",
        "",
        "| Subject | Elements | First exposure | Exactness | Rules |",
        "| ---: | --- | --- | --- | --- |",
    ]
    for record in report.subjects[:max_subjects]:
        rules = ", ".join(r.name for r in report.rules if r.name in record.rules)
        lines.append(
            f"| {record.subject} | {', '.join(sorted(record.elements))} "
            f"| {fmt_time(record.first_exposure)} | {record.exactness.value} | {rules or '-'} |"
        )
    lines.append("")
    return "\n".join(lines)
