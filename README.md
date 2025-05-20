# exposedrows

[![CI](https://github.com/priyal-11/exposedrows/actions/workflows/ci.yml/badge.svg)](https://github.com/priyal-11/exposedrows/actions/workflows/ci.yml)

![exposedrows](assets/hero.png)

exposedrows scopes a database breach from the audit log alone. It takes the SQL an attacker ran with a stolen credential, replays each statement against the database as it was at that statement's timestamp, and reports which data subjects had which data elements (name, SSN, diagnosis, ...) exposed, and when a notification rule such as name + SSN was completed. Where the replay cannot be exact it widens the answer and flags it, so the reported set never misses a person who was actually exposed. All data in this repository is synthetic.

## The problem

An attacker uses a stolen application credential against a telehealth company's patient database. Legal must notify the people whose name plus SSN or diagnosis was exposed. The pgaudit log records statements, not the rows they returned. Notifying everyone in every touched table is costly and alarming; estimating is not defensible. Replaying the queries against today's database is wrong too, because rows inserted, updated or deleted since then change the answer: a patient added after the attack was not exposed by it, and a patient whose SSN was changed afterwards was exposed with the old value.

## How it works

```mermaid
flowchart LR
    A[PostgreSQL csvlog<br/>pgaudit entries] --> B[Select attacker statements<br/>session, user or client]
    B --> C[sqlglot rewrite<br/>key projection + column lineage]
    D[Base Parquet tables<br/>+ timestamped change log] --> E[DuckDB snapshot<br/>as_of statement time]
    C --> F[Replay on snapshot]
    E --> F
    F --> G[Exactness class<br/>exact / over-approximated / non-identifying]
    G --> H[Per-subject data elements<br/>via classification + subject map]
    H --> I[Notification rules<br/>element combinations]
    I --> J[CSV and Markdown report]
```

1. `exposedrows.audit` reads csvlog records that carry `AUDIT: SESSION,...` messages, picks the attacker's statements and substitutes logged `$n` parameters.
2. `exposedrows.rewrite` parses each SELECT with sqlglot (postgres dialect) and adds the primary key of every base table that has a column in the output, through CTEs and derived tables when the key passes through unchanged. It also records lineage from output columns to base columns.
3. `exposedrows.snapshot` builds, for a timestamp, a DuckDB connection whose views show each table as the base Parquet file plus every change up to that instant.
4. `exposedrows.replay` runs the rewritten statement on the snapshot of its own timestamp and resolves the returned keys to data subjects through the YAML subject map (`diagnoses` resolves through `visits`).
5. `exposedrows.classify` and `exposedrows.report` turn columns into elements, combine elements across statements into rule completions, and write CSV and Markdown.

Each statement gets one of three classes:

| Class | Meaning |
| --- | --- |
| `exact` | The replay returns the same rows the attacker got, so the reported subjects equal the true ones. |
| `over-approximated` | A `LIMIT` without a total `ORDER BY`, a volatile function, a `DISTINCT` that hides keys, or syntax the rewriter does not follow, an aggregate whose output lists classified values (`GROUP BY ssn`, `max(ssn)`), or a replay that raises a DuckDB error. Subjects are a superset; the flag is set. |
| `non-identifying` | Aggregates with no identifying `GROUP BY` key that output only numbers (for example `count(*)`) expose no subject. |

`COPY <table> TO STDOUT` exposes every row of the table as of that time.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
exposedrows demo                       # generate synthetic data, scope it, check against ground truth
pytest -q
```

Scoping real inputs:

```bash
exposedrows scope --audit postgres.csv --snapshot base/ --changes changes.parquet \
    --session 65fc1a2b.3f9d --csv report.csv --markdown report.md
exposedrows explain 65fc1a2b.3f9d/9 --audit postgres.csv --snapshot base/ \
    --changes changes.parquet --session 65fc1a2b.3f9d
```

Inputs: `base/` holds one Parquet file per table; `changes.parquet` has the columns `seq`, `ts` (UTC), `table_name`, `op` (`insert`, `update`, `delete`), `pk` and `image` (the full row as JSON). Select the attacker with `--session`, `--user` or `--client` (each repeatable). `--classification`, `--subjects` and `--rules` take your own YAML files; the shipped rules are labelled samples, not legal advice.

## Example output

`exposedrows demo` (seed 136) replays the 15-statement attacker session against a synthetic database of 5,000 patients, 20,000 visits, 8,000 diagnoses, 5,000 insurance rows and 120 staff, with about 2,900 changes over 30 days:

```text
statement         time      exactness          subjects  elements
----------------  --------  -----------------  --------  --------------------------
65fc1a2b.3f9d/1   02:00:10  exact                   500  address,dob,email,name,ssn
65fc1a2b.3f9d/2   02:02:30  non-identifying           0  -
65fc1a2b.3f9d/3   02:04:00  exact                   262  diagnosis,name
65fc1a2b.3f9d/4   02:06:15  exact                   100  ssn
65fc1a2b.3f9d/5   02:08:40  exact                  5094  insurance_id
65fc1a2b.3f9d/6   02:10:00  exact                  4777  -
65fc1a2b.3f9d/7   02:12:20  exact                    32  name
65fc1a2b.3f9d/8   02:14:45  exact                   100  name
65fc1a2b.3f9d/9   02:17:05  over-approximated       551  email,name
65fc1a2b.3f9d/10  02:19:30  exact                   492  email
65fc1a2b.3f9d/11  02:21:10  exact                    88  name
65fc1a2b.3f9d/12  02:23:00  exact                   461  name
65fc1a2b.3f9d/13  02:25:00  over-approximated      5133  dob
65fc1a2b.3f9d/14  02:27:30  exact                   100  name
65fc1a2b.3f9d/15  02:30:00  exact                   588  name,ssn

element       subjects  confirmed
------------  --------  ---------
address            500        500
diagnosis          262        262
dob               5136        500
email             1442        948
insurance_id      5094       5094
name              2521       2030
ssn               1188       1188

rule               subjects  confirmed
-----------------  --------  ---------
name+ssn               1138       1138
name+diagnosis          262        262
name+insurance_id      2496       2009

ground truth check: 15 statements, every returned subject reported; exact statements match exactly
```

Statements 9 and 13 are over-approximated: statement 9 is a `LIMIT` without `ORDER BY` and statement 13 orders by `random()`, so the replay cannot know which rows came back and reports every candidate. In the generator, the true returned rows of those two statements are one plausible return (`LIMIT 50` as written for statement 9, `ORDER BY hash(id)` standing in for `random()` for statement 13), not the only one the database could have produced. Statement 2 is `SELECT count(*) FROM patients` and statement 6 is a `GROUP BY patient_id` that exposes subjects but no classified element. In the totals, "confirmed" counts subjects whose exposure comes from at least one `exact` statement.

`exposedrows explain` on the `LIMIT` statement:

```text
statement: 65fc1a2b.3f9d/9 at 2026-03-21T02:17:05.000Z
sql: SELECT first_name, last_name, email FROM patients WHERE state = 'TX' LIMIT 50
over-approximated: LIMIT without ORDER BY

rewritten sql:
SELECT patients.first_name AS first_name, patients.last_name AS last_name, patients.email AS email, patients.id AS __k0 FROM patients AS patients WHERE patients.state = 'TX'

row identity:
  __k0: pk of patients

lineage:
  first_name <- patients.first_name
  last_name <- patients.last_name
  email <- patients.email
```

## Design decisions

- **One-sided guarantee instead of best effort.** For every statement the reported subjects contain every subject it returned, and equal them when the class is `exact`. The cost is some extra people in over-approximated statements; the benefit is that a notification list built from the report cannot omit an exposed person. The generator records the true returned keys and a test checks both directions.
- **Point-in-time views, not a copy per timestamp.** `as_of(ts)` is a set of DuckDB views over the base Parquet file and the change log (untouched base rows plus the latest image of each touched key). It costs a view query per statement rather than a materialised database, and a change stamped exactly at `ts` counts as already applied.
- **Key projection by rewriting SQL.** Adding primary keys to the user's own SELECT keeps the replay engine (DuckDB) responsible for joins, subqueries and ordering. The price is a supported-syntax boundary: set operations, subqueries in the select list and `DISTINCT` fall back to all rows of the referenced tables for the referenced columns.
- **Order is total only when it is provably total.** A `LIMIT` stays in the replay only if `ORDER BY` covers the primary key of every base table (or the `GROUP BY` keys). Anything weaker, including `ORDER BY` on a non-unique column, drops the `LIMIT` and flags the statement.
- **Combinations complete across statements.** A rule such as name + SSN is checked per subject over all statements, using the later of the two first-exposure times. A rule completed only through an over-approximated statement is reported as possible, with no confirmation time.
- **Classification, subject map and rules are YAML.** Which column is an SSN, how a diagnosis row resolves to a patient and which element combinations trigger notification differ per company and jurisdiction, so none of them is code. The shipped rules are samples.

## Testing

```bash
pytest -q
```

81 tests pass. They cover the audit parser (quoting, parameters, time zones, selection), point-in-time reconstruction on hand-built change logs, rewrite plans and lineage, report assembly, the CLI, and acceptance checks against generator ground truth: exact statements match the true returned subjects, over-approximated ones are supersets and flagged, `count(*)` exposes nobody, aggregates that list classified values and replays that raise degrade to over-approximated, a malformed audit record is skipped with a warning, the Ohio `LIMIT` statement exposes the first 500 Ohio patients as of its own time (a different set from the end of the log), the 30 patients inserted afterwards are never exposed, the 12 patients whose SSN changed afterwards are still reported, ids 1250-1299 complete name + SSN at the name query's time and ids 1200-1249 never do, a rewrite round trip on 50 seeded application queries, and a Hypothesis property that the replay never misses a returned subject.

## Project layout

```text
src/exposedrows/
  audit.py       csvlog and pgaudit parsing, attacker selection, parameter substitution
  snapshot.py    point-in-time DuckDB views from base Parquet and a change log
  rewrite.py     sqlglot rewrite, column lineage, exactness classes
  replay.py      replay on a snapshot, key to subject resolution
  classify.py    YAML classification, subject map and notification rules
  report.py      per-subject report, rule completion, CSV and Markdown
  synth.py       synthetic database, change log, traffic, attacker session, ground truth
  verify.py      checks replay results against recorded ground truth
  cli.py         exposedrows scope | explain | demo
  data/          shipped sample classification, subject map and rules
tests/           pytest suite
```

## License

MIT

## Maintainer

Originally authored by the project's original contributors; currently maintained by **Priyal Shah**, a Data Governance & Analytics Analyst with 4+ years of experience in data analytics, data governance, and business intelligence.

- Email: [priyalshah968@gmail.com](mailto:priyalshah968@gmail.com)
- LinkedIn: [linkedin.com/in/priyal-shah11](https://www.linkedin.com/in/priyal-shah11/)