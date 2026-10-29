from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from .extensions import db

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="Viewer")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    last_login_at = db.Column(db.DateTime)
    def set_password(self, password): self.password_hash = generate_password_hash(password)
    def check_password(self, password): return check_password_hash(self.password_hash, password)

class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), index=True)
    event_type = db.Column(db.String(40), nullable=False)
    action = db.Column(db.String(80), nullable=False)
    safe_metadata = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

class AnalysisRun(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    initiated_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    mode = db.Column(db.String(32), nullable=False)
    source_label = db.Column(db.String(80), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="pending")
    total_records = db.Column(db.Integer, nullable=False, default=0)
    valid_records = db.Column(db.Integer, nullable=False, default=0)
    malformed_records = db.Column(db.Integer, nullable=False, default=0)
    warning_counts_json = db.Column(db.Text, nullable=False, default="{}")
    started_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    completed_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

class ParsedEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    analysis_run_id = db.Column(db.Integer, db.ForeignKey("analysis_run.id", ondelete="CASCADE"), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)
    event_type = db.Column(db.String(24), nullable=False)
    username = db.Column(db.String(256), nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False)
    privilege_level = db.Column(db.String(16), nullable=False)
    raw_line_reference = db.Column(db.Integer, nullable=False)
    parser_warning = db.Column(db.String(40))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

class Finding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    analysis_run_id = db.Column(db.Integer, db.ForeignKey("analysis_run.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_name = db.Column(db.String(100), nullable=False, index=True)
    severity = db.Column(db.String(16), nullable=False, index=True)
    confidence = db.Column(db.String(16), nullable=False)
    evidence_summary = db.Column(db.String(500), nullable=False)
    possible_benign_explanation = db.Column(db.String(500), nullable=False)
    recommended_investigation = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="New", index=True)
    owner_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

class FindingEventLink(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("finding.id", ondelete="CASCADE"), nullable=False, index=True)
    parsed_event_id = db.Column(db.Integer, db.ForeignKey("parsed_event.id", ondelete="CASCADE"), nullable=False, index=True)

class AnalystNote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("finding.id", ondelete="CASCADE"), nullable=False, index=True)
    author_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), index=True)
    note_text = db.Column(db.String(2000), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

class DetectionConfiguration(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    failed_login_threshold = db.Column(db.Integer, nullable=False, default=5)
    failure_window_minutes = db.Column(db.Integer, nullable=False, default=10)
    spray_username_threshold = db.Column(db.Integer, nullable=False, default=5)
    privileged_start_hour = db.Column(db.Integer, nullable=False, default=8)
    privileged_end_hour = db.Column(db.Integer, nullable=False, default=18)
    max_upload_bytes = db.Column(db.Integer, nullable=False, default=2097152)
    retention_guidance = db.Column(db.String(500), nullable=False, default="Remove local database files when no longer needed.")
    updated_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"))
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

class ReportExport(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    requested_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    format = db.Column(db.String(16), nullable=False)
    filter_summary = db.Column(db.String(300), nullable=False)
    finding_count = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
