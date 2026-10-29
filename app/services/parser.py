import csv, io, ipaddress
from collections import Counter
from datetime import datetime, timezone

WARNINGS = {"INVALID_TIMESTAMP", "INVALID_SOURCE_IP", "INVALID_STATUS", "INVALID_EVENT_TYPE", "INVALID_PRIVILEGE_LEVEL", "INVALID_FIELD_COUNT", "INVALID_ENCODING", "INVALID_CSV_HEADER", "FIELD_TOO_LONG", "NUL_BYTE_REJECTED", "EMPTY_USERNAME"}
HEADERS = ["timestamp", "event_type", "username", "source_ip", "status", "privilege_level"]

class ParseFailure(ValueError):
    def __init__(self, reason): self.reason = reason

def _timestamp(value):
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(tzinfo=None)

def _validate(row, line):
    if any(len(str(row.get(k, ""))) > 256 for k in HEADERS): return None, "FIELD_TOO_LONG"
    if not row.get("username", "").strip(): return None, "EMPTY_USERNAME"
    try: stamp = _timestamp(row["timestamp"])
    except (ValueError, TypeError, KeyError): return None, "INVALID_TIMESTAMP"
    try: ip = str(ipaddress.ip_address(row["source_ip"].strip()))
    except (ValueError, TypeError, KeyError): return None, "INVALID_SOURCE_IP"
    et, status, priv = row.get("event_type", "").strip(), row.get("status", "").strip(), row.get("privilege_level", "").strip()
    if et not in {"authentication", "session", "system"}: return None, "INVALID_EVENT_TYPE"
    if status not in {"success", "failure", "unknown"}: return None, "INVALID_STATUS"
    if priv not in {"standard", "privileged", "unknown"}: return None, "INVALID_PRIVILEGE_LEVEL"
    return {"timestamp": stamp, "event_type": et, "username": row["username"].strip(), "source_ip": ip, "status": status, "privilege_level": priv, "raw_line_reference": line}, None

def parse_bytes(data, extension):
    if not data: raise ParseFailure("EMPTY_FILE")
    if len(data) > 2 * 1024 * 1024: raise ParseFailure("FILE_TOO_LARGE")
    try: text = data.decode("utf-8-sig")
    except UnicodeDecodeError: raise ParseFailure("INVALID_ENCODING")
    if "\x00" in text: raise ParseFailure("NUL_BYTE_REJECTED")
    rows = []
    if extension.lower() == ".csv":
        reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
        if (reader.fieldnames is None or len(reader.fieldnames) != len(set(reader.fieldnames))
                or not all(h in reader.fieldnames for h in HEADERS)
                or any(h not in HEADERS + ["raw_line_reference"] for h in reader.fieldnames)):
            raise ParseFailure("INVALID_CSV_HEADER")
        try:
            for line, row in enumerate(reader, start=2):
                if not row or not any((v or "").strip() for v in row.values()): continue
                if None in row or any(len(str(v or "")) > 256 for v in row.values()):
                    rows.append((None, line, "FIELD_TOO_LONG" if None not in row else "INVALID_FIELD_COUNT"))
                    continue
                row = {key: value or "" for key, value in row.items()}
                rows.append((row, line))
                if len(rows) > 10000: raise ParseFailure("TOO_MANY_RECORDS")
        except csv.Error:
            raise ParseFailure("INVALID_CSV_HEADER")
    elif extension.lower() in {".txt", ".log"}:
        for line, content in enumerate(text.splitlines(), start=1):
            if not content.strip(): continue
            parts = content.split("|")
            if len(parts) != 6:
                rows.append((None, line, "INVALID_FIELD_COUNT"))
            else: rows.append((dict(zip(HEADERS, parts)), line))
            if len(rows) > 10000: raise ParseFailure("TOO_MANY_RECORDS")
    else: raise ParseFailure("UNSUPPORTED_EXTENSION")
    valid, warnings = [], Counter()
    for item in rows:
        if len(item) == 3:
            warnings[item[2]] += 1; continue
        parsed, warning = _validate(item[0], item[1])
        if warning: warnings[warning] += 1
        else: valid.append(parsed)
    malformed = sum(warnings.values())
    total = len(rows)
    if malformed > 50 or (total and malformed / total > .25): raise ParseFailure("MALFORMED_LIMIT")
    return valid, dict(warnings), total
