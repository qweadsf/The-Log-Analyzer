# Contributing

- Develop locally with Python 3.11+ and the pinned requirements.
- Run `pytest -q` before submitting a change.
- Use synthetic data only in committed fixtures and documentation.
- Never commit `.env`, credentials, real logs, database files, or customer data.
- Preserve the defensive scope: no scans, probes, external requests, shell execution, collection, or offensive capability.
- Validate inputs server-side and keep user-facing errors generic.
- Document limitations and avoid claims that automated findings confirm an incident.
