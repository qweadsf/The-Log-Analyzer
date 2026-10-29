from flask import Blueprint, render_template, request, redirect, url_for, flash, abort
from flask_login import current_user
from ..decorators import roles_required
from ..extensions import db
from ..models import Finding, AnalystNote, ParsedEvent, FindingEventLink
from ..models import User
from ..models import utcnow
from ..audit import record
bp = Blueprint("findings", __name__, url_prefix="/findings")
@bp.get("")
@roles_required("Admin", "Analyst", "Viewer")
def index():
    q = Finding.query
    for key, column in [("severity", Finding.severity), ("status", Finding.status), ("rule", Finding.rule_name)]:
        value = request.args.get(key, "")
        if value: q = q.filter(column == value)
    username = request.args.get("username", "").strip()
    source_ip = request.args.get("source_ip", "").strip()
    if username or source_ip:
        q = q.join(FindingEventLink).join(ParsedEvent)
        if username: q = q.filter(ParsedEvent.username == username)
        if source_ip: q = q.filter(ParsedEvent.source_ip == source_ip)
        q = q.distinct()
    start_date, end_date = request.args.get("start_date", ""), request.args.get("end_date", "")
    try:
        if start_date:
            from datetime import date
            q = q.filter(Finding.created_at >= date.fromisoformat(start_date))
        if end_date:
            from datetime import date, timedelta
            q = q.filter(Finding.created_at < date.fromisoformat(end_date) + timedelta(days=1))
    except ValueError: abort(400)
    page = max(1, request.args.get("page", 1, type=int))
    pagination = q.order_by(Finding.created_at.desc()).paginate(page=page, per_page=20, error_out=False)
    return render_template("findings.html", pagination=pagination)
@bp.get("/<int:finding_id>")
@roles_required("Admin", "Analyst", "Viewer")
def detail(finding_id):
    finding = db.session.get(Finding, finding_id)
    if not finding: abort(404)
    links = db.session.query(ParsedEvent).join(FindingEventLink, ParsedEvent.id == FindingEventLink.parsed_event_id).filter(FindingEventLink.finding_id == finding.id).all()
    notes = AnalystNote.query.filter_by(finding_id=finding.id).order_by(AnalystNote.created_at.desc()).all()
    return render_template("finding_detail.html", finding=finding, events=links, notes=notes)
@bp.post("/<int:finding_id>/update")
@roles_required("Admin", "Analyst")
def update(finding_id):
    finding = db.session.get(Finding, finding_id)
    if not finding: abort(404)
    status = request.form.get("status", finding.status)
    if status not in {"New", "In Review", "Closed", "False Positive"}: abort(400)
    finding.status = status
    owner = request.form.get("owner_user_id", "").strip()
    if owner:
        try:
            owner_id = int(owner)
        except ValueError: abort(400)
        assignee = db.session.get(User, owner_id)
        if assignee is None or not assignee.is_active or assignee.role not in {"Admin", "Analyst"}: abort(400)
        finding.owner_user_id = owner_id
    else:
        finding.owner_user_id = None
    note = request.form.get("note", "").strip()
    if len(note) > 2000: abort(400)
    if note: db.session.add(AnalystNote(finding_id=finding.id, author_user_id=current_user.id, note_text=note))
    record("finding_updated", actor_id=current_user.id, target_id=finding.id, status=status); db.session.commit()
    flash("Finding updated.", "success"); return redirect(url_for("findings.detail", finding_id=finding.id))
