"""Parser for PostgreSQL csvlog files that carry pgaudit ``AUDIT: SESSION`` messages."""

from __future__ import annotations

import csv
import io
import re
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

# csvlog column positions (PostgreSQL 14+): log_time, user_name, database_name, process_id,
# connection_from, session_id, session_line_num, command_tag, session_start_time,
# virtual_transaction_id, transaction_id, error_severity, sql_state_code, message, ...
_LOG_TIME, _USER, _DATABASE, _CONNECTION, _SESSION_ID, _MESSAGE = 0, 1, 2, 4, 5, 13
_MIN_FIELDS = 14

_PREFIX = "AUDIT: SESSION,"
_NO_PARAMS = {"", "<not logged>", "<none>"}
_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")
# A single-quoted string literal, or a $n placeholder. Placeholders inside literals stay.
_PLACEHOLDER = re.compile(r"'(?:[^']|'')*'|\$(\d+)")


class AuditParseError(ValueError):
    """A csvlog record could not be read as a pgaudit session message."""


@dataclass(frozen=True)
class AuditEntry:
    log_time: datetime
    user: str
    database: str
    client: str
    session_id: str
    statement_number: int
    substatement_number: int
    klass: str
    command: str
    statement: str
    params: tuple[str, ...]

    @property
    def id(self) -> str:
        suffix = "" if self.substatement_number == 1 else f".{self.substatement_number}"
        return f"{self.session_id}/{self.statement_number}{suffix}"

    @property
    def client_host(self) -> str:
        return _host(self.client)

    @property
    def sql(self) -> str:
        """The statement with ``$n`` parameters replaced by their logged values."""
        return substitute_parameters(self.statement, self.params)


def _host(connection_from: str) -> str:
    if connection_from.startswith("["):
        return connection_from[1 : connection_from.index("]")]
    if connection_from.count(":") == 1:
        return connection_from.split(":", 1)[0]
    return connection_from


def parse_log_time(text: str) -> datetime:
    """csvlog times look like ``2026-03-21 02:00:05.120 UTC``; other zones are converted."""
    text = text.strip()
    match = re.match(
        r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)(?: ([A-Za-z]+|[+-]\d\d(?::?\d\d)?))?$", text
    )
    if not match:
        raise AuditParseError(f"unreadable log_time {text!r}")
    stamp, zone = match.groups()
    parsed = datetime.fromisoformat(stamp)
    if zone is None or zone.upper() in ("UTC", "GMT", "Z"):
        return parsed.replace(tzinfo=UTC)
    if zone[0] in "+-":
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:] or 0)
        offset = timedelta(hours=hours, minutes=minutes)
        return (parsed - offset if zone[0] == "+" else parsed + offset).replace(tzinfo=UTC)
    raise AuditParseError(f"unsupported time zone {zone!r} in log_time {text!r}")


def _parse_message(message: str) -> tuple[int, int, str, str, str, tuple[str, ...]] | None:
    if not message.startswith(_PREFIX):
        return None
    fields = next(csv.reader(io.StringIO(message[len(_PREFIX) :])), [])
    if len(fields) < 7:
        raise AuditParseError(f"pgaudit message has {len(fields)} fields, expected 7 or 8")
    statement_id, substatement_id, klass, command = fields[0], fields[1], fields[2], fields[3]
    statement = fields[6]
    raw = fields[7] if len(fields) > 7 else ""
    params: tuple[str, ...] = ()
    if raw not in _NO_PARAMS:
        params = tuple(next(csv.reader(io.StringIO(raw)), []))
    return int(statement_id), int(substatement_id), klass, command, statement, params


def parse_audit(source: Iterable[str] | Path | str) -> Iterator[AuditEntry]:
    """Yield one entry per pgaudit session message; other log records are skipped.

    A pgaudit message that cannot be read (too few fields, non-numeric ids) is reported with a
    ``UserWarning`` and skipped; the rest of the log is still parsed.
    """
    if isinstance(source, (str, Path)):
        with open(source, newline="", encoding="utf-8") as handle:
            yield from parse_audit(handle)
        return
    for record in csv.reader(source):
        if len(record) < _MIN_FIELDS:
            continue
        try:
            parsed = _parse_message(record[_MESSAGE])
        except ValueError as error:
            warnings.warn(
                f"skipping malformed pgaudit record at {record[_LOG_TIME]}: {error}",
                stacklevel=2,
            )
            continue
        if parsed is None:
            continue
        statement_id, substatement_id, klass, command, statement, params = parsed
        yield AuditEntry(
            log_time=parse_log_time(record[_LOG_TIME]),
            user=record[_USER],
            database=record[_DATABASE],
            client=record[_CONNECTION],
            session_id=record[_SESSION_ID],
            statement_number=statement_id,
            substatement_number=substatement_id,
            klass=klass,
            command=command,
            statement=statement,
            params=params,
        )


def _literal(value: str) -> str:
    if _NUMBER.match(value):
        return value
    return "'" + value.replace("'", "''") + "'"


def substitute_parameters(statement: str, params: tuple[str, ...]) -> str:
    """Replace ``$n`` with the logged value of parameter n.

    The log does not record parameter types, so a value that reads as a number is inserted
    as a number and anything else as a quoted string. Placeholders inside string literals
    are left alone. A placeholder with no logged value is left in place.
    """

    def replace(match: re.Match[str]) -> str:
        number = match.group(1)
        if number is None:
            return match.group(0)
        index = int(number) - 1
        if 0 <= index < len(params):
            return _literal(params[index])
        return match.group(0)

    return _PLACEHOLDER.sub(replace, statement)


def select_attacker(
    entries: Iterable[AuditEntry],
    sessions: Iterable[str] = (),
    users: Iterable[str] = (),
    clients: Iterable[str] = (),
) -> list[AuditEntry]:
    """Entries from any listed session id, user name or client address, in log order."""
    session_set, user_set, client_set = set(sessions), set(users), set(clients)
    if not (session_set or user_set or client_set):
        raise ValueError("give at least one session id, user or client address")
    picked = [
        e
        for e in entries
        if e.session_id in session_set or e.user in user_set or e.client_host in client_set
    ]
    return sorted(
        picked, key=lambda e: (e.log_time, e.session_id, e.statement_number, e.substatement_number)
    )


def format_csvlog_line(
    log_time: datetime,
    user: str,
    database: str,
    process_id: int,
    client: str,
    session_id: str,
    line_number: int,
    command_tag: str,
    statement_number: int,
    klass: str,
    command: str,
    statement: str,
    params: Iterable[str] = (),
    application_name: str = "app",
) -> str:
    """One csvlog record carrying a pgaudit session message (used by the generator and tests)."""
    inner = io.StringIO()
    writer = csv.writer(inner, lineterminator="")
    param_list = list(params)
    if param_list:
        packed = io.StringIO()
        csv.writer(packed, lineterminator="").writerow(param_list)
        param_field = packed.getvalue()
    else:
        param_field = "<not logged>"
    writer.writerow([statement_number, 1, klass, command, "", "", statement, param_field])
    message = _PREFIX + inner.getvalue()
    stamp = log_time.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.") + (
        f"{log_time.microsecond // 1000:03d} UTC"
    )
    started = log_time.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerow(
        [
            stamp,
            user,
            database,
            process_id,
            client,
            session_id,
            line_number,
            command_tag,
            started,
            "3/0",
            0,
            "LOG",
            "00000",
            message,
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            application_name,
            "client backend",
            "",
            0,
        ]
    )
    return out.getvalue()
