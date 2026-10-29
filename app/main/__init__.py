from flask import Blueprint, render_template
from flask_login import login_required
from sqlalchemy import func
from ..extensions import db
from ..models import AnalysisRun, Finding, ParsedEvent, FindingEventLink
bp = Blueprint("main", __name__)
@bp.get("/")
@login_required
def dashboard():
    runs = AnalysisRun.query.order_by(AnalysisRun.created_at.desc()).limit(10).all()
    findings = Finding.query.order_by(Finding.created_at.desc()).limit(8).all()
    counts = {s: Finding.query.filter_by(severity=s).count() for s in ["Low", "Medium", "High", "Critical"]}
    latest = AnalysisRun.query.filter_by(status="completed").order_by(AnalysisRun.completed_at.desc()).first()
    return render_template("dashboard.html", runs=runs, findings=findings, counts=counts,
                           event_count=ParsedEvent.query.count(), finding_count=Finding.query.count(),
                           failed_count=ParsedEvent.query.filter_by(status="failure").count(),
                           source_count=db.session.query(func.count(func.distinct(ParsedEvent.source_ip))).join(FindingEventLink, ParsedEvent.id == FindingEventLink.parsed_event_id).scalar() or 0,
                           last_analysis=latest.completed_at if latest else None)
