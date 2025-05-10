"""Synthetic telehealth database, change log, application traffic and attacker session.

Everything is generated from a seed (136 by default) and is fictional: names are drawn from
short lists, Social Security numbers use the 9xx area range that is never issued, e-mail
addresses sit on the reserved example.org domain and the attacker connects from a
documentation address.

Injected patterns, all recorded in ``truth.json``:

* an attacker session of 15 statements on day 21 of the log, run with the application's own
  credential from a different address;
* patients 1200-1349 (state WY, no visits) appear only in the SSN-only and name-only
  statements, so ids 1250-1299 are the only ones to complete name + SSN, and only at the
  moment the name statement runs;
* three patients among the first 500 from Ohio are deleted, two move to another state and two
  outside patients move to Ohio right after the Ohio statement, so replaying it against the
  end of the log gives a different answer;
* 30 patients are inserted and 12 Californian SSNs are updated right after the last
  statement.

``truth.json`` also holds, for every attacker statement, the primary keys it really returned.
They come from running hand-written queries against a copy of the database that is advanced
change by change up to each statement's timestamp, a different mechanism from the views that
``snapshot.as_of`` builds.
"""

from __future__ import annotations

import csv
import io
import json
import random
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb

from exposedrows.audit import format_csvlog_line

SEED = 136
BASE_TIME = datetime(2026, 3, 1, tzinfo=UTC)
LOG_DAYS = 30
ATTACK_START = datetime(2026, 3, 21, 2, 0, 0, tzinfo=UTC)
ATTACK_SESSION = "65fc1a2b.3f9d"
ATTACK_CLIENT = "203.0.113.77:51244"
ATTACK_USER = "svc_telehealth_app"
APP_USER = "svc_telehealth_app"
DATABASE = "telehealth"

N_PATIENTS, N_VISITS, N_DIAGNOSES, N_STAFF = 5000, 20000, 8000, 120
APP_STATEMENTS = 8000
SSN_ONLY_RANGE = (1200, 1299)
NAME_RANGE = (1250, 1349)
SPECIAL_RANGE = (1200, 1349)

DDL = {
    "patients": (
        "id BIGINT, first_name VARCHAR, last_name VARCHAR, ssn VARCHAR, dob DATE, "
        "address VARCHAR, email VARCHAR, state VARCHAR, created_at TIMESTAMP"
    ),
    "visits": "id BIGINT, patient_id BIGINT, staff_id BIGINT, visit_date DATE, reason VARCHAR",
    "diagnoses": "id BIGINT, visit_id BIGINT, code VARCHAR, description VARCHAR",
    "insurance": "id BIGINT, patient_id BIGINT, payer VARCHAR, member_id VARCHAR",
    "staff": "id BIGINT, name VARCHAR, role VARCHAR",
}
COLUMN_TYPES = {
    t: [tuple(part.split()) for part in ddl.split(", ")] for t, ddl in DDL.items()
}  # fmt: skip

FIRST = ["Ava", "Liam", "Noah", "Mia", "Zoe", "Eli", "Ivy", "Max", "Ada", "Leo", "Amy", "Ben",
         "Cam", "Dee", "Eve", "Fay", "Gus", "Hal", "Ian", "Joy", "Kai", "Lia", "Moe", "Nia",
         "Oli", "Pam", "Quin", "Rae", "Sam", "Tia", "Uma", "Vic", "Wes", "Xia", "Yan", "Zed",
         "Abe", "Bea", "Cy", "Dot"]  # fmt: skip
LAST = ["Alder", "Birch", "Cedar", "Dunn", "Elm", "Frost", "Glen", "Hale", "Iver", "Jett",
        "Knox", "Lowe", "Marsh", "Nash", "Oakes", "Pike", "Quill", "Reed", "Stone", "Thorn",
        "Vance", "Wick", "Yates", "Zane", "Ashby", "Brook", "Crane", "Drake", "Ellis", "Finch",
        "Grove", "Hart", "Ives", "Joyce", "Kerr", "Lyle", "Moss", "Nye", "Orr", "Penn"]  # fmt: skip
STATES = ["OH", "CA", "TX", "FL", "NY", "MI", "WA", "PA", "IL", "GA"]
STATE_WEIGHTS = [16, 12, 11, 10, 10, 9, 8, 8, 8, 8]
PAYERS = ["Aetna", "Cigna", "Humana", "Anthem", "UnitedHealth", "Kaiser"]
REASONS = ["Telehealth follow-up", "New patient intake", "Prescription refill", "Lab review",
           "Annual check", "Urgent care", "Behavioral health", "Nutrition counselling"]  # fmt: skip
DIAGNOSES = [
    ("I10", "Essential hypertension"), ("E11.9", "Type 2 diabetes"), ("J45.909", "Asthma"),
    ("F41.1", "Generalized anxiety disorder"), ("M54.5", "Low back pain"),
    ("E78.5", "Hyperlipidemia"), ("K21.9", "Reflux disease"), ("G43.909", "Migraine"),
    ("F32.9", "Depressive disorder"), ("N39.0", "Urinary tract infection"),
    ("J06.9", "Upper respiratory infection"), ("L20.9", "Atopic dermatitis"),
]  # fmt: skip
ROLES = ["physician", "nurse", "therapist", "coordinator", "pharmacist"]


def _iso(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.replace(tzinfo=None).isoformat(sep=" ", timespec="microseconds")
    if isinstance(value, date):
        return value.isoformat()
    return value


def _naive(ts: datetime) -> datetime:
    return ts.astimezone(UTC).replace(tzinfo=None)


@dataclass
class Change:
    seq: int
    ts: datetime  # UTC
    table: str
    op: str
    pk: int
    image: dict[str, Any]


@dataclass
class AttackSpec:
    offset_seconds: int
    sql: str
    params: tuple[str, ...] = ()
    truth_keys: dict[str, str] = field(default_factory=dict)
    truth_subjects: str | None = None


def _attack_specs() -> list[AttackSpec]:
    join_where = "v.visit_date BETWEEN '2026-02-09' AND '2026-02-15'"
    join_from = (
        "FROM patients p JOIN visits v ON v.patient_id = p.id JOIN diagnoses d ON d.visit_id = v.id"
    )
    cte_from = "FROM patients p JOIN visits v ON v.patient_id = p.id"
    cte_where = "v.visit_date >= '2026-03-10' AND p.state = 'TX'"
    return [
        AttackSpec(
            10,
            "SELECT * FROM patients WHERE state = 'OH' ORDER BY id LIMIT 500",
            truth_keys={
                "patients": "SELECT id FROM patients WHERE state = 'OH' ORDER BY id LIMIT 500"
            },
        ),
        AttackSpec(150, "SELECT count(*) FROM patients"),
        AttackSpec(
            240,
            "SELECT p.first_name, p.last_name, v.visit_date, d.description "
            "FROM patients p JOIN visits v ON v.patient_id = p.id "
            "JOIN diagnoses d ON d.visit_id = v.id "
            f"WHERE {join_where}",
            truth_keys={
                "patients": f"SELECT DISTINCT p.id {join_from} WHERE {join_where}",
                "visits": f"SELECT DISTINCT v.id {join_from} WHERE {join_where}",
                "diagnoses": f"SELECT DISTINCT d.id {join_from} WHERE {join_where}",
            },
        ),
        AttackSpec(
            375,
            "SELECT ssn FROM patients WHERE id BETWEEN 1200 AND 1299",
            truth_keys={"patients": "SELECT id FROM patients WHERE id BETWEEN 1200 AND 1299"},
        ),
        AttackSpec(
            520, "COPY insurance TO STDOUT", truth_keys={"insurance": "SELECT id FROM insurance"}
        ),
        AttackSpec(
            600,
            "SELECT patient_id, count(*) AS visit_count FROM visits GROUP BY patient_id",
            truth_subjects="SELECT DISTINCT patient_id FROM visits",
        ),
        AttackSpec(
            740,
            "WITH recent AS (SELECT id, patient_id, visit_date FROM visits "
            "WHERE visit_date >= '2026-03-10') "
            "SELECT p.first_name, p.last_name, r.visit_date FROM patients p "
            "JOIN recent r ON r.patient_id = p.id WHERE p.state = 'TX'",
            truth_keys={
                "patients": f"SELECT DISTINCT p.id {cte_from} WHERE {cte_where}",
                "visits": f"SELECT DISTINCT v.id {cte_from} WHERE {cte_where}",
            },
        ),
        AttackSpec(
            885,
            "SELECT id, first_name, last_name FROM patients WHERE id BETWEEN $1 AND $2",
            params=("1250", "1349"),
            truth_keys={"patients": "SELECT id FROM patients WHERE id BETWEEN 1250 AND 1349"},
        ),
        AttackSpec(
            1025,
            "SELECT first_name, last_name, email FROM patients WHERE state = 'TX' LIMIT 50",
            truth_keys={"patients": "SELECT id FROM patients WHERE state = 'TX' LIMIT 50"},
        ),
        AttackSpec(
            1170,
            "SELECT email FROM patients WHERE id IN (SELECT patient_id FROM visits "
            "WHERE reason = 'Telehealth follow-up' AND visit_date >= '2026-02-01')",
            truth_keys={
                "patients": "SELECT id FROM patients WHERE id IN (SELECT patient_id FROM visits "
                "WHERE reason = 'Telehealth follow-up' AND visit_date >= '2026-02-01')"
            },
        ),
        AttackSpec(
            1270,
            "SELECT p.first_name, p.last_name FROM patients p WHERE EXISTS "
            "(SELECT 1 FROM insurance i WHERE i.patient_id = p.id AND i.payer = 'Aetna') "
            "AND p.state = 'NY'",
            truth_keys={
                "patients": "SELECT id FROM patients p WHERE EXISTS (SELECT 1 FROM insurance i "
                "WHERE i.patient_id = p.id AND i.payer = 'Aetna') AND p.state = 'NY'"
            },
        ),
        AttackSpec(
            1380,
            "SELECT p.id, p.last_name, count(v.id) AS visits FROM patients p "
            "JOIN visits v ON v.patient_id = p.id WHERE p.state = 'FL' "
            "GROUP BY p.id, p.last_name",
            truth_keys={
                "patients": "SELECT DISTINCT p.id FROM patients p JOIN visits v "
                "ON v.patient_id = p.id WHERE p.state = 'FL'"
            },
        ),
        AttackSpec(
            1500,
            "SELECT id, dob FROM patients WHERE state = 'WA' ORDER BY random() LIMIT 25",
            truth_keys={
                "patients": "SELECT id FROM patients WHERE state = 'WA' ORDER BY hash(id) LIMIT 25"
            },
        ),
        AttackSpec(
            1650,
            "SELECT first_name, last_name FROM patients WHERE state = 'MI' "
            "ORDER BY id LIMIT 100 OFFSET 200",
            truth_keys={
                "patients": "SELECT id FROM patients WHERE state = 'MI' "
                "ORDER BY id LIMIT 100 OFFSET 200"
            },
        ),
        AttackSpec(
            1800,
            "SELECT id, first_name, last_name, ssn FROM patients WHERE state = 'CA'",
            truth_keys={"patients": "SELECT id FROM patients WHERE state = 'CA'"},
        ),
    ]


class _World:
    """Row model used to write valid change images while the change log is generated."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.rows: dict[str, dict[int, dict[str, Any]]] = {t: {} for t in DDL}
        self.next_id: dict[str, int] = {}
        self.changes: list[Change] = []

    def add_base(self, table: str, row: dict[str, Any]) -> None:
        self.rows[table][row["id"]] = row
        self.next_id[table] = max(self.next_id.get(table, 0), row["id"]) + 1

    def emit(self, ts: datetime, table: str, op: str, row: dict[str, Any]) -> None:
        if op == "delete":
            self.rows[table].pop(row["id"])
        else:
            self.rows[table][row["id"]] = dict(row)
        self.changes.append(Change(len(self.changes) + 1, ts, table, op, row["id"], dict(row)))

    def new_id(self, table: str) -> int:
        value = self.next_id[table]
        self.next_id[table] = value + 1
        return value

    def pick(self, table: str, predicate=None) -> dict[str, Any] | None:
        ids = sorted(self.rows[table])
        for _ in range(60):
            row = self.rows[table][self.rng.choice(ids)]
            if predicate is None or predicate(row):
                return row
        return None


def _fake_ssn(rng: random.Random) -> str:
    """A number in the 9xx area range, which is never issued."""
    return f"9{rng.randint(0, 99):02d}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"


def _special(patient_id: int) -> bool:
    return SPECIAL_RANGE[0] <= patient_id <= SPECIAL_RANGE[1]


def _new_patient(world: _World, ts: datetime, state: str | None = None) -> dict[str, Any]:
    rng = world.rng
    pid = world.new_id("patients")
    first, last = rng.choice(FIRST), rng.choice(LAST)
    return {
        "id": pid,
        "first_name": first,
        "last_name": last,
        "ssn": _fake_ssn(rng),
        "dob": date(1940, 1, 1) + timedelta(days=rng.randrange(0, 365 * 65)),
        "address": f"{rng.randint(10, 9999)} {rng.choice(LAST)} St, {rng.choice(STATES)}",
        "email": f"{first.lower()}.{last.lower()}{pid}@example.org",
        "state": state or rng.choices(STATES, STATE_WEIGHTS)[0],
        "created_at": _naive(ts),
    }


def _new_insurance(world: _World, patient_id: int) -> dict[str, Any]:
    rng = world.rng
    return {
        "id": patient_id,
        "patient_id": patient_id,
        "payer": rng.choice(PAYERS),
        "member_id": f"M{rng.randint(10**8, 10**9 - 1)}",
    }


def _build_base(world: _World) -> None:
    rng = world.rng
    base_ts = BASE_TIME - timedelta(days=1)
    for i in range(1, N_STAFF + 1):
        world.add_base("staff", {"id": i, "name": f"{rng.choice(FIRST)} {rng.choice(LAST)}",
                                 "role": rng.choice(ROLES)})  # fmt: skip
    for i in range(1, N_PATIENTS + 1):
        world.next_id["patients"] = i
        row = _new_patient(world, base_ts - timedelta(days=rng.randrange(1, 900)))
        if _special(i):
            row["state"] = "WY"
        world.rows["patients"][i] = row
        world.next_id["patients"] = i + 1
        world.add_base("insurance", _new_insurance(world, i))
    eligible = [i for i in range(1, N_PATIENTS + 1) if not _special(i)]
    for i in range(1, N_VISITS + 1):
        world.add_base("visits", {
            "id": i,
            "patient_id": rng.choice(eligible),
            "staff_id": rng.randint(1, N_STAFF),
            "visit_date": date(2025, 9, 1) + timedelta(days=rng.randrange(0, 180)),
            "reason": rng.choice(REASONS),
        })  # fmt: skip
    for i in range(1, N_DIAGNOSES + 1):
        code, description = rng.choice(DIAGNOSES)
        world.add_base("diagnoses", {"id": i, "visit_id": rng.randint(1, N_VISITS),
                                     "code": code, "description": description})  # fmt: skip


def _random_times(rng: random.Random, count: int) -> list[datetime]:
    window_start = ATTACK_START - timedelta(minutes=5)
    window_end = ATTACK_START + timedelta(minutes=35)
    times = []
    while len(times) < count:
        ts = BASE_TIME + timedelta(milliseconds=rng.randrange(0, LOG_DAYS * 86_400_000))
        if not window_start <= ts < window_end:
            times.append(ts)
    return times


def _delete_patient(world: _World, ts: datetime, pid: int) -> None:
    """Remove a patient with their insurance row, visits and diagnoses (as a cascade would)."""
    visits = [v for v in world.rows["visits"].values() if v["patient_id"] == pid]
    visit_ids = {v["id"] for v in visits}
    for d in [d for d in world.rows["diagnoses"].values() if d["visit_id"] in visit_ids]:
        world.emit(ts, "diagnoses", "delete", d)
    for v in visits:
        world.emit(ts, "visits", "delete", v)
    if pid in world.rows["insurance"]:
        world.emit(ts, "insurance", "delete", world.rows["insurance"][pid])
    world.emit(ts, "patients", "delete", world.rows["patients"][pid])


def _random_change(world: _World, ts: datetime, kind: str) -> None:
    rng = world.rng
    if kind == "ins_patient":
        row = _new_patient(world, ts)
        world.emit(ts, "patients", "insert", row)
        world.emit(ts + timedelta(milliseconds=1), "insurance", "insert",
                   _new_insurance(world, row["id"]))  # fmt: skip
    elif kind == "ins_visit":
        patient = world.pick("patients", lambda r: not _special(r["id"]))
        if patient:
            world.emit(ts, "visits", "insert", {
                "id": world.new_id("visits"), "patient_id": patient["id"],
                "staff_id": rng.randint(1, N_STAFF), "visit_date": _naive(ts).date(),
                "reason": rng.choice(REASONS),
            })  # fmt: skip
    elif kind == "ins_diag":
        visit = world.pick("visits")
        code, description = rng.choice(DIAGNOSES)
        if visit:
            world.emit(ts, "diagnoses", "insert", {
                "id": world.new_id("diagnoses"), "visit_id": visit["id"], "code": code,
                "description": description,
            })  # fmt: skip
    elif kind == "upd_patient":
        row = world.pick("patients", lambda r: not _special(r["id"]))
        if row:
            field_name = rng.choice(["email", "address", "state"])
            new = dict(row)
            if field_name == "state":
                new["state"] = rng.choices(STATES, STATE_WEIGHTS)[0]
            elif field_name == "email":
                new["email"] = f"{row['first_name'].lower()}{rng.randint(1, 999)}@example.org"
            else:
                new["address"] = f"{rng.randint(10, 9999)} {rng.choice(LAST)} Ave"
            world.emit(ts, "patients", "update", new)
    elif kind == "upd_visit":
        row = world.pick("visits")
        if row:
            world.emit(ts, "visits", "update", {**row, "reason": rng.choice(REASONS)})
    elif kind == "upd_insurance":
        row = world.pick("insurance", lambda r: not _special(r["id"]))
        if row:
            world.emit(ts, "insurance", "update", {**row, "payer": rng.choice(PAYERS)})
    elif kind == "del_visit":
        row = world.pick("visits")
        if row:
            for d in [d for d in world.rows["diagnoses"].values() if d["visit_id"] == row["id"]]:
                world.emit(ts, "diagnoses", "delete", d)
            world.emit(ts, "visits", "delete", row)
    elif kind == "del_diag":
        row = world.pick("diagnoses")
        if row:
            world.emit(ts, "diagnoses", "delete", row)
    elif kind == "del_insurance":
        row = world.pick("insurance", lambda r: not _special(r["id"]))
        if row:
            world.emit(ts, "insurance", "delete", row)


RANDOM_KINDS = {
    "ins_patient": 200, "ins_visit": 900, "ins_diag": 350, "upd_patient": 450,
    "upd_visit": 250, "upd_insurance": 100, "del_visit": 120, "del_diag": 100,
    "del_insurance": 60,
}  # fmt: skip


def _early_ohio_mutation(world: _World, ts: datetime) -> None:
    """Right after the Ohio statement: change who the first 500 Ohio patients are."""
    ohio = sorted(i for i, r in world.rows["patients"].items() if r["state"] == "OH")[:500]
    for k, rank in enumerate((10, 100, 300)):
        _delete_patient(world, ts + timedelta(seconds=k), ohio[rank])
    for k, rank in enumerate((50, 200)):
        row = world.rows["patients"][ohio[rank]]
        world.emit(ts + timedelta(seconds=3 + k), "patients", "update", {**row, "state": "NY"})
    outside = [
        i for i in sorted(world.rows["patients"])
        if i < ohio[-1] and world.rows["patients"][i]["state"] != "OH" and not _special(i)
    ]  # fmt: skip
    for k, pid in enumerate(outside[:2]):
        row = world.rows["patients"][pid]
        world.emit(ts + timedelta(seconds=5 + k), "patients", "update", {**row, "state": "OH"})


def _late_mutation(world: _World, ts: datetime) -> tuple[list[int], list[int]]:
    """Right after the last statement: 30 new Californians and 12 updated Californian SSNs."""
    inserted = []
    for k in range(30):
        row = _new_patient(world, ts + timedelta(seconds=k), state="CA")
        world.emit(ts + timedelta(seconds=k), "patients", "insert", row)
        world.emit(ts + timedelta(seconds=k, milliseconds=1), "insurance", "insert",
                   _new_insurance(world, row["id"]))  # fmt: skip
        inserted.append(row["id"])
    californians = sorted(
        i for i, r in world.rows["patients"].items()
        if r["state"] == "CA" and i <= N_PATIENTS and not _special(i)
    )  # fmt: skip
    updated = sorted(world.rng.sample(californians, 12))
    for k, pid in enumerate(updated):
        row = world.rows["patients"][pid]
        ssn = _fake_ssn(world.rng)
        world.emit(ts + timedelta(seconds=40 + k), "patients", "update", {**row, "ssn": ssn})
    return inserted, updated


def _build_changes(world: _World, attack_times: list[datetime]) -> tuple[list[int], list[int]]:
    rng = world.rng
    events: list[tuple[datetime, int, str]] = []
    kinds = [k for k, n in RANDOM_KINDS.items() for _ in range(n)]
    for ts, kind in zip(_random_times(rng, len(kinds)), rng.sample(kinds, len(kinds)), strict=True):
        events.append((ts, 0, kind))
    events.append((attack_times[0] + timedelta(seconds=51), 1, "early_ohio"))
    events.append((attack_times[-1] + timedelta(seconds=5), 1, "late"))
    events.sort(key=lambda e: (e[0], e[1]))
    inserted: list[int] = []
    updated: list[int] = []
    for ts, _, kind in events:
        if kind == "early_ohio":
            _early_ohio_mutation(world, ts)
        elif kind == "late":
            inserted, updated = _late_mutation(world, ts)
        else:
            _random_change(world, ts, kind)
    world.changes.sort(key=lambda c: (c.ts, c.seq))
    for seq, change in enumerate(world.changes, start=1):
        change.seq = seq
    return inserted, updated


# ----- application traffic -----

AppTemplate = tuple[str, Callable[[random.Random, date], tuple[str, ...]]]


def _pid(rng: random.Random, day: date) -> tuple[str, ...]:
    return (str(rng.randint(1, N_PATIENTS)),)


def _recent_day(rng: random.Random, day: date) -> str:
    return (day - timedelta(days=rng.randint(0, 20))).isoformat()


APP_TEMPLATES: list[AppTemplate] = [
    ("SELECT first_name, last_name, email FROM patients WHERE id = $1", _pid),
    (
        "SELECT v.id, v.visit_date, v.reason FROM visits v WHERE v.patient_id = $1 "
        "ORDER BY v.visit_date DESC, v.id DESC LIMIT 10",
        _pid,
    ),
    (
        "SELECT d.code, d.description FROM diagnoses d JOIN visits v ON v.id = d.visit_id "
        "WHERE v.patient_id = $1",
        _pid,
    ),
    ("SELECT payer, member_id FROM insurance WHERE patient_id = $1", _pid),
    (
        "SELECT p.id, p.last_name FROM patients p WHERE p.state = $1 ORDER BY p.id LIMIT 20",
        lambda rng, day: (rng.choice(STATES),),
    ),
    (
        "SELECT count(*) FROM visits WHERE visit_date = $1",
        lambda rng, day: (_recent_day(rng, day),),
    ),
    (
        "SELECT s.name, s.role FROM staff s WHERE s.id = $1",
        lambda rng, day: (str(rng.randint(1, N_STAFF)),),
    ),
    (
        "SELECT p.first_name, p.last_name, v.visit_date FROM patients p "
        "JOIN visits v ON v.patient_id = p.id WHERE v.visit_date = $1",
        lambda rng, day: (_recent_day(rng, day),),
    ),
    (
        "WITH due AS (SELECT patient_id, id FROM visits WHERE visit_date >= $1) "
        "SELECT p.last_name, due.id FROM patients p JOIN due ON due.patient_id = p.id "
        "WHERE p.state = $2",
        lambda rng, day: (_recent_day(rng, day), rng.choice(STATES)),
    ),
    (
        "SELECT email FROM patients WHERE id IN (SELECT patient_id FROM visits "
        "WHERE staff_id = $1 AND visit_date >= $2)",
        lambda rng, day: (str(rng.randint(1, N_STAFF)), _recent_day(rng, day)),
    ),
    (
        "SELECT p.id, count(v.id) AS n FROM patients p JOIN visits v ON v.patient_id = p.id "
        "WHERE p.state = $1 GROUP BY p.id",
        lambda rng, day: (rng.choice(STATES),),
    ),
    (
        "SELECT i.payer, p.last_name FROM insurance i JOIN patients p ON p.id = i.patient_id "
        "WHERE i.payer = $1 ORDER BY i.id, p.id LIMIT 15",
        lambda rng, day: (rng.choice(PAYERS),),
    ),
    (
        "SELECT p.first_name, v.reason FROM patients p JOIN visits v ON v.patient_id = p.id "
        "WHERE v.reason = $1 AND p.state = $2 ORDER BY p.id, v.id LIMIT 25",
        lambda rng, day: (rng.choice(REASONS), rng.choice(STATES)),
    ),
    (
        "INSERT INTO visits (patient_id, staff_id, visit_date, reason) VALUES ($1, $2, $3, $4)",
        lambda rng, day: (
            str(rng.randint(1, N_PATIENTS)),
            str(rng.randint(1, N_STAFF)),
            day.isoformat(),
            rng.choice(REASONS),
        ),
    ),
    (
        "UPDATE patients SET email = $1 WHERE id = $2",
        lambda rng, day: (
            f"user{rng.randint(1, 9999)}@example.org",
            str(rng.randint(1, N_PATIENTS)),
        ),
    ),
]
APP_WEIGHTS = [14, 8, 8, 8, 6, 4, 3, 6, 5, 5, 5, 4, 4, 10, 10]
APP_CLIENTS = [f"10.20.{i // 4}.{10 + i % 4}" for i in range(12)]


@dataclass
class _Logged:
    ts: datetime
    user: str
    client: str
    session: str
    sql: str
    params: tuple[str, ...]
    klass: str
    command: str


def _command_of(sql: str) -> tuple[str, str]:
    word = sql.split(None, 1)[0].upper()
    word = "SELECT" if word == "WITH" else word
    return ("WRITE" if word in {"INSERT", "UPDATE", "DELETE"} else "READ"), word


def _app_traffic(rng: random.Random, count: int) -> list[_Logged]:
    sessions = []
    for idx in range(36):
        sid = f"65fb{idx:04x}.{rng.randint(0x1000, 0xFFFF):x}"
        sessions.append((sid, APP_CLIENTS[idx % len(APP_CLIENTS)]))
    out = []
    for _ in range(count):
        ts = BASE_TIME + timedelta(milliseconds=rng.randrange(0, LOG_DAYS * 86_400_000))
        sql, make = rng.choices(APP_TEMPLATES, APP_WEIGHTS)[0]
        session, client = rng.choice(sessions)
        klass, command = _command_of(sql)
        out.append(
            _Logged(ts, APP_USER, client, session, sql, make(rng, ts.date()), klass, command)
        )
    return out


def _attack_traffic(specs: list[AttackSpec]) -> list[_Logged]:
    out = []
    for spec in specs:
        klass, command = _command_of(spec.sql)
        at = ATTACK_START + timedelta(seconds=spec.offset_seconds)
        out.append(
            _Logged(at, ATTACK_USER, ATTACK_CLIENT, ATTACK_SESSION, spec.sql, spec.params,
                    klass, command)
        )  # fmt: skip
    return out


def _write_audit(path: Path, logged: list[_Logged]) -> None:
    """csvlog with pgaudit session messages plus ordinary server messages the parser skips."""
    ordered = sorted(logged, key=lambda e: (e.ts, e.session))
    counters: dict[str, int] = {}
    lines = []
    for index, entry in enumerate(ordered):
        number = counters[entry.session] = counters.get(entry.session, 0) + 1
        lines.append(
            format_csvlog_line(
                entry.ts,
                entry.user,
                DATABASE,
                4000 + index % 900,
                entry.client,
                entry.session,
                number,
                entry.command,
                number,
                entry.klass,
                entry.command,
                entry.sql,
                entry.params,
            )  # fmt: skip
        )
        if index % 500 == 0:
            out = io.StringIO()
            csv.writer(out, lineterminator="\n").writerow(
                [entry.ts.strftime("%Y-%m-%d %H:%M:%S.000 UTC"), entry.user, DATABASE,
                 4000, entry.client, entry.session, 0, "authentication", "", "3/0", 0, "LOG",
                 "00000", "connection authorized: user=" + entry.user, "", "", "", "", "", "",
                 "", "", "app", "client backend", "", 0]
            )  # fmt: skip
            lines.append(out.getvalue())
    path.write_text("".join(lines), encoding="utf-8")


# ----- parquet output -----


def _write_base(directory: Path, world_rows: dict[str, dict[int, dict[str, Any]]]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    with tempfile.TemporaryDirectory(dir=directory) as scratch:
        for table, ddl in DDL.items():
            names = [c for c, _ in COLUMN_TYPES[table]]
            staged = Path(scratch) / f"{table}.csv"
            with staged.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle, lineterminator="\n")
                writer.writerow(names)
                for _, row in sorted(world_rows[table].items()):
                    writer.writerow([_iso(row[n]) for n in names])
            con.execute(f"CREATE TABLE {table} ({ddl})")
            con.execute(f"COPY {table} FROM '{staged}' (FORMAT CSV, HEADER)")
            con.execute(f"COPY {table} TO '{directory / (table + '.parquet')}' (FORMAT PARQUET)")
    con.close()


def _write_changes(path: Path, changes: list[Change]) -> None:
    con = duckdb.connect()
    con.execute(
        "CREATE TABLE changes (seq BIGINT, ts TIMESTAMP, table_name VARCHAR, op VARCHAR, "
        "pk BIGINT, image VARCHAR)"
    )
    con.executemany(
        "INSERT INTO changes VALUES (?, ?, ?, ?, ?, ?)",
        [
            [
                c.seq,
                _naive(c.ts),
                c.table,
                c.op,
                c.pk,
                json.dumps({k: _iso(v) for k, v in c.image.items()}, sort_keys=True),
            ]
            for c in changes
        ],  # fmt: skip
    )
    con.execute(f"COPY (SELECT * FROM changes ORDER BY seq) TO '{path}' (FORMAT PARQUET)")
    con.close()


# ----- ground truth -----

_SUBJECT_SQL = {
    "patients": "SELECT id FROM patients WHERE id IN (SELECT unnest(?))",
    "visits": "SELECT patient_id FROM visits WHERE id IN (SELECT unnest(?))",
    "insurance": "SELECT patient_id FROM insurance WHERE id IN (SELECT unnest(?))",
    "diagnoses": "SELECT v.patient_id FROM diagnoses d JOIN visits v ON v.id = d.visit_id "
    "WHERE d.id IN (SELECT unnest(?))",
}


def _apply(con: duckdb.DuckDBPyConnection, change: Change) -> None:
    names = [c for c, _ in COLUMN_TYPES[change.table]]
    if change.op == "insert":
        marks = ", ".join("?" for _ in names)
        con.execute(f"INSERT INTO {change.table} VALUES ({marks})",
                    [change.image[n] for n in names])  # fmt: skip
    elif change.op == "update":
        sets = ", ".join(f"{n} = ?" for n in names if n != "id")
        con.execute(f"UPDATE {change.table} SET {sets} WHERE id = ?",
                    [change.image[n] for n in names if n != "id"] + [change.pk])  # fmt: skip
    else:
        con.execute(f"DELETE FROM {change.table} WHERE id = ?", [change.pk])


def _ground_truth(
    base_dir: Path, changes: list[Change], specs: list[AttackSpec]
) -> dict[str, dict[str, Any]]:
    """Run the attacker's queries on a live copy advanced change by change."""
    con = duckdb.connect()
    for table in DDL:
        con.execute(
            f"CREATE TABLE {table} AS "
            f"SELECT * FROM read_parquet('{base_dir / (table + '.parquet')}')"
        )
    pending = iter(changes)
    waiting = next(pending, None)
    truth: dict[str, dict[str, Any]] = {}
    for number, spec in enumerate(specs, start=1):
        at = ATTACK_START + timedelta(seconds=spec.offset_seconds)
        while waiting is not None and waiting.ts <= at:
            _apply(con, waiting)
            waiting = next(pending, None)
        keys: dict[str, list[int]] = {}
        subjects: set[int] = set()
        for table, query in spec.truth_keys.items():
            found = sorted({row[0] for row in con.execute(query).fetchall()})
            keys[table] = found
            for row in con.execute(_SUBJECT_SQL[table], [found]).fetchall():
                subjects.add(row[0])
        if spec.truth_subjects:
            subjects |= {row[0] for row in con.execute(spec.truth_subjects).fetchall()}
        truth[f"{ATTACK_SESSION}/{number}"] = {
            "sql": spec.sql,
            "params": list(spec.params),
            "time": at.isoformat(),
            "keys": keys,
            "subjects": sorted(subjects),
        }
    con.close()
    return truth


@dataclass
class Dataset:
    directory: Path
    snapshot_dir: Path
    changes: Path
    audit: Path
    truth_path: Path
    truth: dict[str, Any]


def generate(
    directory: Path | str, seed: int = SEED, app_statements: int = APP_STATEMENTS
) -> Dataset:
    """Write the base snapshot, change log, audit log and ground truth under ``directory``."""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    world = _World(rng)
    _build_base(world)
    base_rows = {t: {i: dict(r) for i, r in rows.items()} for t, rows in world.rows.items()}
    snapshot_dir = out / "snapshot"
    _write_base(snapshot_dir, base_rows)

    specs = _attack_specs()
    attack_times = [ATTACK_START + timedelta(seconds=s.offset_seconds) for s in specs]
    inserted, updated = _build_changes(world, attack_times)
    changes_path = out / "changes.parquet"
    _write_changes(changes_path, world.changes)

    logged = _app_traffic(rng, app_statements) + _attack_traffic(specs)
    audit_path = out / "audit.csv"
    _write_audit(audit_path, logged)

    statements = _ground_truth(snapshot_dir, world.changes, specs)
    truth = {
        "seed": seed,
        "attacker": {"session": ATTACK_SESSION, "user": ATTACK_USER, "client": ATTACK_CLIENT},
        "statements": statements,
        "inserted_after_attack": inserted,
        "ssn_updated_after_attack": updated,
        "ssn_only_range": list(SSN_ONLY_RANGE),
        "name_range": list(NAME_RANGE),
    }
    truth_path = out / "truth.json"
    truth_path.write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return Dataset(out, snapshot_dir, changes_path, audit_path, truth_path, truth)
