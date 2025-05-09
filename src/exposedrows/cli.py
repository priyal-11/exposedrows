"""Command line: ``exposedrows scope | explain | demo``."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from exposedrows.audit import AuditEntry, parse_audit, select_attacker
from exposedrows.classify import (
    Classification,
    Rule,
    SubjectMap,
    load_classification,
    load_rules,
    load_subject_map,
)
from exposedrows.replay import StatementResult, scope_statements
from exposedrows.report import (
    build_report,
    fmt_time,
    format_statements,
    format_totals,
    to_csv,
    to_markdown,
)
from exposedrows.rewrite import analyze
from exposedrows.snapshot import Snapshot


class CliError(Exception):
    """A usage problem reported without a traceback."""


def _add_config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--classification", help="YAML column-to-element map (default: built in)")
    parser.add_argument("--subjects", help="YAML subject map (default: built in)")
    parser.add_argument("--rules", help="YAML notification rules (default: built in sample)")


def _add_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--audit", required=True, help="PostgreSQL csvlog file with pgaudit")
    parser.add_argument("--snapshot", required=True, help="directory of base Parquet files")
    parser.add_argument("--changes", help="Parquet change log (omit for an unchanged snapshot)")
    parser.add_argument("--session", action="append", default=[], help="attacker session id")
    parser.add_argument("--user", action="append", default=[], help="attacker database user")
    parser.add_argument("--client", action="append", default=[], help="attacker client address")
    _add_config(parser)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exposedrows",
        description="Scope a data breach by replaying logged attacker SQL on a point-in-time "
        "snapshot.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scope = sub.add_parser("scope", help="list the subjects and elements the attacker exposed")
    _add_inputs(scope)
    scope.add_argument("--csv", help="write the per-subject CSV report here")
    scope.add_argument("--markdown", help="write the Markdown report here")

    explain = sub.add_parser("explain", help="show how one statement is replayed")
    explain.add_argument("statement", help="statement id, as printed by scope (session/number)")
    _add_inputs(explain)

    demo = sub.add_parser("demo", help="generate synthetic data, scope it, check against truth")
    demo.add_argument("--out", help="keep the generated files in this directory")
    demo.add_argument("--seed", type=int, default=136)
    _add_config(demo)
    return parser


def _load_config(args: argparse.Namespace) -> tuple[Classification, SubjectMap, tuple[Rule, ...]]:
    classification = load_classification(args.classification)
    subjects = load_subject_map(args.subjects)
    rules = load_rules(args.rules, classification)
    return classification, subjects, rules


def _attacker_entries(args: argparse.Namespace) -> list[AuditEntry]:
    if not (args.session or args.user or args.client):
        raise CliError("give at least one of --session, --user or --client")
    picked = select_attacker(parse_audit(args.audit), args.session, args.user, args.client)
    if not picked:
        raise CliError("no audit statements match the attacker selection")
    return picked


def _open_snapshot(args: argparse.Namespace, subjects: SubjectMap) -> Snapshot:
    primary_keys = {name: spec.primary_key for name, spec in subjects.tables.items()}
    return Snapshot(args.snapshot, args.changes, primary_keys)


def run_scope(results: Sequence[StatementResult], rules: Sequence[Rule], out: list[str]) -> None:
    report = build_report(results, rules)
    out.append(format_statements(results))
    out.append("")
    out.append(format_totals(report))


def cmd_scope(args: argparse.Namespace) -> str:
    classification, subjects, rules = _load_config(args)
    entries = _attacker_entries(args)
    snapshot = _open_snapshot(args, subjects)
    results = scope_statements(entries, snapshot, subjects, classification)
    report = build_report(results, rules)
    if args.csv:
        Path(args.csv).write_text(to_csv(report), encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(to_markdown(report), encoding="utf-8")
    lines: list[str] = []
    run_scope(results, rules, lines)
    return "\n".join(lines)


def cmd_explain(args: argparse.Namespace) -> str:
    classification, subjects, _ = _load_config(args)
    entries = _attacker_entries(args)
    chosen = [e for e in entries if e.id == args.statement]
    if not chosen:
        known = ", ".join(e.id for e in entries[:5])
        raise CliError(f"statement {args.statement!r} not found (for example: {known})")
    entry = chosen[0]
    snapshot = _open_snapshot(args, subjects)
    plan = analyze(entry.sql, snapshot.schema(), subjects, classification)
    lines = [
        f"statement: {entry.id} at {fmt_time(entry.log_time)}",
        f"sql: {entry.sql}",
        plan.described,
        "",
        "rewritten sql:",
        plan.rewritten_sql or "(none; see the plan below)",
    ]
    if plan.bindings:
        lines += ["", "row identity:"]
        for b in plan.bindings:
            lines.append(f"  {b.column}: {b.kind} of {b.table}")
    if plan.lineage:
        lines += ["", "lineage:"]
        for column in plan.lineage:
            origin = ", ".join(f"{s.table}.{s.column}" for s in column.sources) or "(constant)"
            lines.append(f"  {column.name} <- {origin}")
    if plan.kind in ("copy", "fallback"):
        lines += ["", "replayed as all rows of:"]
        for table, columns in plan.tables.items():
            lines.append(f"  {table}({', '.join(sorted(columns))})")
    return "\n".join(lines)


def cmd_demo(args: argparse.Namespace) -> str:
    from exposedrows.verify import check_against_truth

    classification, subjects, rules = _load_config(args)
    with tempfile.TemporaryDirectory(prefix="exposedrows-") as scratch:
        from exposedrows.synth import generate

        target = Path(args.out) if args.out else Path(scratch)
        data = generate(target, seed=args.seed)
        entries = select_attacker(
            parse_audit(data.audit), sessions=[data.truth["attacker"]["session"]]
        )
        snapshot = Snapshot(
            data.snapshot_dir,
            data.changes,
            {n: s.primary_key for n, s in subjects.tables.items()},
        )
        results = scope_statements(entries, snapshot, subjects, classification)
        lines: list[str] = []
        run_scope(results, rules, lines)
        problems = check_against_truth(results, data.truth)
        lines.append("")
        if problems:
            lines.append("ground truth check FAILED:")
            lines += [f"  {p}" for p in problems]
        else:
            lines.append(
                f"ground truth check: {len(results)} statements, every returned subject "
                "reported; exact statements match exactly"
            )
        return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {"scope": cmd_scope, "explain": cmd_explain, "demo": cmd_demo}
    try:
        print(handlers[args.command](args))
    except CliError as error:
        print(f"exposedrows: {error}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError) as error:
        print(f"exposedrows: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
