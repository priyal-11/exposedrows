from __future__ import annotations

import io
from datetime import UTC, datetime

import pytest

from exposedrows.audit import (
    AuditParseError,
    format_csvlog_line,
    parse_audit,
    parse_log_time,
    select_attacker,
    substitute_parameters,
)

WHEN = datetime(2026, 3, 21, 2, 0, 5, 120000, tzinfo=UTC)


def line(session="s1", user="app", client="10.0.0.5:5000", number=1, sql="SELECT 1", params=()):
    return format_csvlog_line(
        WHEN,
        user,
        "db",
        77,
        client,
        session,
        number,
        "SELECT",
        number,
        "READ",
        "SELECT",
        sql,
        params,
    )


def test_round_trip_of_a_statement_with_commas_quotes_and_newlines():
    sql = "SELECT 'a,b', \"x\"\nFROM t WHERE n = 'it''s'"
    (entry,) = parse_audit(io.StringIO(line(sql=sql)))
    assert entry.statement == sql
    assert entry.user == "app"
    assert entry.session_id == "s1"
    assert entry.klass == "READ" and entry.command == "SELECT"
    assert entry.log_time == WHEN


def test_logged_parameters_are_read_and_substituted():
    text = line(sql="SELECT * FROM t WHERE a = $1 AND b = $2 AND c = $1", params=("7", "O'Neil"))
    (entry,) = parse_audit(io.StringIO(text))
    assert entry.params == ("7", "O'Neil")
    assert entry.sql == "SELECT * FROM t WHERE a = 7 AND b = 'O''Neil' AND c = 7"


def test_not_logged_parameters_leave_placeholders_alone():
    (entry,) = parse_audit(io.StringIO(line(sql="SELECT $1")))
    assert entry.params == ()
    assert entry.sql == "SELECT $1"


def test_placeholders_inside_string_literals_are_not_substituted():
    assert substitute_parameters("SELECT '$1', $1", ("5",)) == "SELECT '$1', 5"
    assert substitute_parameters("SELECT $3", ("5",)) == "SELECT $3"


def test_other_log_records_are_skipped():
    other = (
        ",".join(
            ['"2026-03-21 02:00:00.000 UTC"', "app", "db", "1", "x", "s1", "0", "LOG"]
            + ['""'] * 5
            + ['"connection authorized"']
            + ['""'] * 8
        )
        + "\n"
    )
    entries = list(parse_audit(io.StringIO(other + line())))
    assert len(entries) == 1


def test_entry_ids_and_client_host():
    (a,) = parse_audit(io.StringIO(line(number=4, client="203.0.113.77:51244")))
    assert a.id == "s1/4"
    assert a.client_host == "203.0.113.77"
    (b,) = parse_audit(io.StringIO(line(client="[2001:db8::1]:4000")))
    assert b.client_host == "2001:db8::1"


def test_selection_by_session_user_or_client_in_log_order():
    text = (
        line(session="a", user="u1", client="1.1.1.1:1", number=1)
        + line(session="b", user="u2", client="2.2.2.2:1", number=1)
        + line(session="c", user="u3", client="3.3.3.3:1", number=1)
    )
    entries = list(parse_audit(io.StringIO(text)))
    assert [e.session_id for e in select_attacker(entries, sessions=["b"])] == ["b"]
    assert [e.session_id for e in select_attacker(entries, users=["u1", "u3"])] == ["a", "c"]
    assert [e.session_id for e in select_attacker(entries, clients=["2.2.2.2"])] == ["b"]
    with pytest.raises(ValueError):
        select_attacker(entries)


def test_log_time_zones_are_converted_to_utc():
    assert parse_log_time("2026-03-21 02:00:05.120 UTC") == WHEN
    assert parse_log_time("2026-03-21 04:00:05.120 +02") == WHEN
    assert parse_log_time("2026-03-20 21:00:05.120 -05:00") == WHEN
    with pytest.raises(AuditParseError):
        parse_log_time("yesterday")
    with pytest.raises(AuditParseError):
        parse_log_time("2026-03-21 02:00:05 EST")


def test_a_malformed_pgaudit_record_is_reported_and_skipped_not_fatal():
    bad = line(number=2).replace(
        "AUDIT: SESSION,2,1,READ,SELECT,,,SELECT 1,<not logged>", "AUDIT: SESSION,2,1"
    )
    assert bad != line(number=2)
    text = line(number=1) + bad + line(number=3)
    with pytest.warns(UserWarning, match="malformed pgaudit record"):
        entries = list(parse_audit(io.StringIO(text)))
    assert [e.statement_number for e in entries] == [1, 3]
