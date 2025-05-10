"""Compare replay results with the generator's recorded ground truth."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from exposedrows.replay import StatementResult
from exposedrows.rewrite import Exactness


def check_against_truth(results: Sequence[StatementResult], truth: dict[str, Any]) -> list[str]:
    """Problems found, empty when the one-sided guarantee holds for every statement.

    Reported subjects must contain every subject the statement really returned; for statements
    classed ``exact`` they must be equal. A statement that is not ``exact`` must say so.
    """
    problems = []
    for result in results:
        recorded = truth["statements"].get(result.entry.id)
        if recorded is None:
            problems.append(f"{result.entry.id}: no ground truth recorded")
            continue
        wanted = set(recorded["subjects"])
        got = set(result.subjects)
        if not wanted <= got:
            problems.append(f"{result.entry.id}: {len(wanted - got)} returned subjects missed")
        if result.exactness is Exactness.EXACT and got != wanted:
            problems.append(f"{result.entry.id}: exact but {len(got ^ wanted)} subjects differ")
    return problems
