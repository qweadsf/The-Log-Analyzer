import json
from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app
from flask_login import current_user
from werkzeug.utils import secure_filename
from ..decorators import roles_required
from ..extensions import db
from ..models import AnalysisRun, ParsedEvent, Finding, FindingEventLink, DetectionConfiguration, utcnow
from ..services.parser import parse_bytes, ParseFailure
from ..services.detection import detect
from ..audit import record
from pathlib import Path
bp = Blueprint("analysis", __name__, url_prefix="/analysis")
ALLOWED = {".csv", ".txt", ".log"}

def _save_run(data, extension, mode, label):
    run = AnalysisRun(initiated_by_user_id=current_user.id, mode=mode, source_label=label, status="parsing")
    db.session.add(run); db.session.flush()
    valid, warnings, total = parse_bytes(data, extension)
    run.total_records, run.valid_records, run.malformed_records = total, len(valid), sum(warnings.values())
    run.warning_counts_json = json.dumps(warnings); run.status = "completed"; run.completed_at = utcnow()
    events = []
    for item in valid:
        event = ParsedEvent(analysis_run_id=run.id, **item); db.session.add(event); events.append(event)
    db.session.flush()
    config = DetectionConfiguration.query.first() or DetectionConfiguration(failed_login_threshold=5, failure_window_minutes=10, spray_username_threshold=5, privileged_start_hour=8, privileged_end_hour=18, max_upload_bytes=2097152)
    for result in detect(events, config, run.malformed_records, run.total_records):
        finding = Finding(analysis_run_id=run.id, rule_name=result["rule_name"], severity=result["severity"], confidence=result["confidence"], evidence_summary=result["evidence_summary"], possible_benign_explanation=result["possible_benign_explanation"], recommended_investigation=result["recommended_investigation"])
        db.session.add(finding); db.session.flush()
        for event in result["events"]: db.session.add(FindingEventLink(finding_id=finding.id, parsed_event_id=event.id))
    record("parsing_completed", actor_id=current_user.id, analysis_run_id=run.id, valid_count=len(valid), malformed_count=run.malformed_records)
    record("analysis_completed", actor_id=current_user.id, analysis_run_id=run.id, count=len(valid))
    db.session.commit()
    return run

@bp.get("")
@roles_required("Admin", "Analyst")
def index(): return render_template("analyse.html")

@bp.post("/demo")
@roles_required("Admin", "Analyst")
def demo():
    sample = Path(current_app.root_path).parent / "sample_data" / "synthetic_auth_events.csv"
    record("demo_started", actor_id=current_user.id)
    try:
        run = _save_run(sample.read_bytes(), ".csv", "demo", "synthetic-demo.csv")
        record("demo_completed", actor_id=current_user.id, analysis_run_id=run.id)
        db.session.commit(); return redirect(url_for("analysis.results", run_id=run.id))
    except (ParseFailure, OSError):
        db.session.rollback(); record("parsing_failed", actor_id=current_user.id, reason_code="DEMO_PARSE_FAILED"); db.session.commit()
        flash("The demo data could not be analysed.", "error"); return redirect(url_for("analysis.index"))

@bp.post("/upload")
@roles_required("Admin", "Analyst")
def upload():
    upload = request.files.get("file")
    if request.form.get("authorised") != "yes": flash("Confirm that you are authorised to analyse this file.", "error"); return redirect(url_for("analysis.index"))
    if upload is None or not upload.filename: flash("Select one supported log file.", "error"); return redirect(url_for("analysis.index"))
    ext = Path(upload.filename).suffix.lower()
    if ext not in ALLOWED: record("upload_rejected", actor_id=current_user.id, extension=ext[:10], reason_code="UNSUPPORTED_EXTENSION"); db.session.commit(); flash("The selected file is not supported.", "error"); return redirect(url_for("analysis.index"))
    config = DetectionConfiguration.query.first()
    max_bytes = min(2 * 1024 * 1024, config.max_upload_bytes if config else 2 * 1024 * 1024)
    data = upload.stream.read(max_bytes + 1)
    if len(data) > max_bytes: record("upload_rejected", actor_id=current_user.id, extension=ext, byte_count=len(data), reason_code="FILE_TOO_LARGE"); db.session.commit(); return render_template("error.html", title="File too large", message="The selected file exceeds the configured upload limit."), 413
    try:
        run = _save_run(data, ext, "authorised_local_file", "authorised-local-upload" + ext)
        record("upload_accepted", actor_id=current_user.id, extension=ext, byte_count=len(data), valid_count=run.valid_records, malformed_count=run.malformed_records, analysis_run_id=run.id)
        db.session.commit(); del data
        return redirect(url_for("analysis.results", run_id=run.id))
    except ParseFailure as error:
        db.session.rollback(); record("upload_rejected", actor_id=current_user.id, extension=ext, reason_code=error.reason); record("parsing_failed", actor_id=current_user.id, reason_code=error.reason); db.session.commit()
        flash("The file could not be analysed. Check its format and contents.", "error"); return redirect(url_for("analysis.index"))

@bp.get("/runs/<int:run_id>")
@roles_required("Admin", "Analyst", "Viewer")
def results(run_id):
    run = db.session.get(AnalysisRun, run_id)
    if run is None or run.status != "completed": from flask import abort; abort(404)
    return render_template("results.html", run=run, findings=Finding.query.filter_by(analysis_run_id=run.id).all())
