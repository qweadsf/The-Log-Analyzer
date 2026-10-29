# Security notes

## Defensive and local-only scope

SentinelLog analyses only its synthetic sample or a single user-selected local file after an authorization confirmation. It contains no scanning, probing, credential attack, automation, or outbound network feature.

## File handling

Uploads are constrained to `.csv`, `.txt`, or `.log`, UTF-8, and 2 MB. The server checks the byte limit independently of the browser, reads the data into memory, validates its schema, and does not persist the uploaded bytes or original path/name. Stored event references are row numbers. Do not upload confidential, client, or production data unless you have explicit authorization and an approved handling process.

## Local operation

The default runner binds to `127.0.0.1`, uses local SQLite, disables debug mode, sets security headers, and does not make external requests. Keep `.env` private and use a unique `SECRET_KEY`. If adapting for HTTPS, set secure session cookies and review deployment controls.

## Reporting a security issue

This portfolio project has no dedicated security response service. For a private review, contact the project maintainer through the repository channel you received this project from. Do not include real logs, credentials, or other sensitive data in an issue report.
