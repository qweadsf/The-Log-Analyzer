import json
from .extensions import db
from .models import AuditEvent

SAFE_KEYS = {"extension", "byte_count", "valid_count", "malformed_count", "reason_code", "analysis_run_id", "actor_id", "count", "format", "target_id", "role", "status"}

def record(action, **metadata):
    actor_id = metadata.pop("actor_id", None)
    safe = {k: v for k, v in metadata.items() if k in SAFE_KEYS and isinstance(v, (str, int, float, bool, type(None)))}
    db.session.add(AuditEvent(actor_user_id=actor_id, event_type="security", action=action, safe_metadata=json.dumps(safe, separators=(",", ":"))))
