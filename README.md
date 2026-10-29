# The Log Analyzer — Security Log Analyzer & Incident Triage Dashboard

The Log Analyzer is a local Flask application for defensive analysis of synthetic authentication data or one explicitly selected local log file. It is intended for portfolio demonstrations, SOC learning, and authorised internal labs. Findings are automated indicators and require human analyst validation.

## Defensive scope

The application parses only its built-in synthetic dataset or one local `.csv`, `.txt`, or `.log` file selected by an Admin or Analyst. It does not scan systems, search folders, contact external services, or transmit data. Uploaded bytes are parsed in memory and are not retained after parsing. Use only with logs and systems you own or are explicitly authorised to analyse.

## Features

- Local user accounts with Admin, Analyst, and Viewer roles; no public registration.
- CSRF-protected forms, password hashing, local login throttling, server-side RBAC, and safe error pages.
- Synthetic Demo Mode and authorised single-file analysis (UTF-8, maximum 2 MB).
- Explainable rules for repeated failures, spray-like patterns, failure bursts followed by success, unusual privileged hours, elevated failure volume, and malformed-record rates.
- Findings triage, event references, analyst notes, assignment, safe audit events, and CSV/Markdown/printable HTML reports.
- Local SQLite storage and a responsive dark dashboard.

## Technology and architecture

Python 3.11+, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Werkzeug password hashing, SQLite, Jinja2, standard-library CSV/date/IP parsing, and pytest. The application factory in `app/__init__.py` wires extensions, blueprints, CLI commands, security headers, and generic error handling. Parsing and detection live in `app/services/`; persistent entities live in `app/models.py`; each feature area has a Flask blueprint.

## Folder structure

- `app/auth/` — login and logout.
- `app/main/` — dashboard and health summary.
- `app/analysis/` — demo and single-file analysis routes.
- `app/findings/` — triage, event evidence, status, assignment, and notes.
- `app/reports/` — filtered exports.
- `app/admin/` — audit log, user administration, and detection settings.
- `app/services/` — in-memory parser and local detection engine.
- `app/templates/`, `app/static/` — server-rendered interface and local CSS.
- `sample_data/` — synthetic demonstration data only.
- `tests/` — isolated pytest coverage using temporary SQLite databases.
- `instance/` — runtime local database location; database files are ignored by Git.

## Windows setup

From PowerShell in the extracted `sentinellog` folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and replace `SECRET_KEY` with a random secret. For example, run `python -c "import secrets; print(secrets.token_urlsafe(48))"` and copy the result into `.env`. Keep `.env` private; it is excluded from source control and the provided ZIP.

Initialize the local database and create the first Admin interactively:

```powershell
flask --app run.py init-db
flask --app run.py create-admin
```

Run locally at `http://127.0.0.1:5000`:

```powershell
python run.py
```

`debug=False` is the default, and the development server binds only to loopback. For HTTPS deployments, set `SESSION_COOKIE_SECURE=True` and deploy behind a properly configured local TLS endpoint; the application is designed for local HTTP use.

Run tests with `pytest -q`. Tests use temporary SQLite files outside the repository and synthetic fixtures only.

## Analysis formats

Demo Mode parses a fresh read of `sample_data/synthetic_auth_events.csv` per run and never edits the sample. Results show `Demo Mode — synthetic data only.`

Authorised Local File Mode requires the checkbox “I confirm I am authorised to analyse this file.” The extension must be `.csv`, `.txt`, or `.log`; content must be UTF-8 and no larger than 2 MB. Original filenames and file paths are not stored. Files are not saved to disk.

CSV requires the case-sensitive columns `timestamp,event_type,username,source_ip,status,privilege_level`; optional `raw_line_reference` input is ignored and the stored reference is the row number. Pipe text uses exactly six fields per non-empty line:

```text
2026-01-12T09:00:00Z|authentication|alex.demo|192.0.2.10|success|standard
```

Timestamps with timezones are normalized to UTC; timezone-free timestamps are treated as UTC. IP addresses must parse via Python `ipaddress`. Event types are `authentication`, `session`, `system`; statuses are `success`, `failure`, `unknown`; privilege levels are `standard`, `privileged`, `unknown`. Fields are limited to 256 characters. Invalid encodings, NUL bytes, malformed CSV headers, and excessive malformed records fail safely.

## Roles

| Capability | Admin | Analyst | Viewer |
|---|---:|---:|---:|
| View dashboard and findings | Yes | Yes | Yes |
| Run demo or upload authorised file | Yes | Yes | No |
| Change status, assignment, add notes | Yes | Yes | No |
| Export reports | Yes | Yes | No |
| Audit log, users, detection settings | Yes | No | No |

## Detection rules

The local explainable engine detects repeated failed logins by account/source, a password-spray-like pattern across usernames, success after a failure burst, successful privileged activity outside the configured UTC baseline hours, elevated failure volume, and high malformed-record rates. Defaults are conservative. The output describes a suspicious pattern requiring analyst validation; it does not confirm an attack. False positives can result from shared systems, user mistakes, test activity, clock differences, or incomplete source data.

## Findings and reports

Findings are listed with severity and status filters and include event row references, evidence summaries, possible benign explanations, and safe investigation recommendations. Admins and Analysts can update status and assignment or add notes. Reports export findings only, never raw uploads. CSV formula-leading cells are neutralized, and every format includes the human-validation disclaimer.

## Security and privacy

The Log Analyzer uses local SQLite, ORM queries, escaped Jinja templates, CSRF protection, server-side role checks, Werkzeug password hashes, HttpOnly/SameSite cookies, security response headers, and generic errors. Login errors use the same generic text. The local login throttle is conservative and session-scoped. Audit events contain safe labels/counts, not raw lines, passwords, tokens, cookies, or uploaded bytes. Raw uploads are not retained after parsing. No systems are scanned and no files are transmitted. No outbound network clients, DNS, reputation lookups, telemetry, or background workers are included.

## Interview talking points

- Explain why parsing is in-memory and why the original filename is discarded.
- Describe server-side RBAC and CSRF checks across state-changing routes.
- Walk through detection evidence and false-positive explanations.
- Discuss the tradeoffs of a local SQLite deployment and session-scoped throttling.
- Show how export formula neutralization reduces spreadsheet risks.

## Future enhancements (not implemented)

Potential future work includes stronger database retention controls, finer-grained audit filters, and additional explicitly documented input schemas. These are future ideas and are not current features.
