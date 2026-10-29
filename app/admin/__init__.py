from flask import Blueprint, render_template, request, redirect, url_for, abort, flash
from werkzeug.security import generate_password_hash
from ..decorators import roles_required
from ..extensions import db
from ..models import User, AuditEvent, DetectionConfiguration
from ..models import utcnow
from ..audit import record
bp = Blueprint("admin", __name__, url_prefix="/admin")
@bp.get("/audit")
@roles_required("Admin")
def audit():
    page = max(1, request.args.get("page", 1, type=int))
    q = AuditEvent.query
    action = request.args.get("action", "").strip()
    if action:
        if action not in {"login_success", "login_failure", "logout", "demo_started", "demo_completed", "upload_accepted", "upload_rejected", "parsing_completed", "parsing_failed", "analysis_completed", "finding_updated", "report_export", "settings_changed", "user_created", "user_updated"}: abort(400)
        q = q.filter_by(action=action)
    pagination = q.order_by(AuditEvent.created_at.desc()).paginate(page=page, per_page=30, error_out=False)
    return render_template("audit.html", pagination=pagination)
@bp.get("/users")
@roles_required("Admin")
def users(): return render_template("users.html", users=User.query.order_by(User.username).all())
@bp.post("/users/create")
@roles_required("Admin")
def create_user():
    from flask_login import current_user
    username, password, role = request.form.get("username", "").strip(), request.form.get("password", ""), request.form.get("role", "Viewer")
    if not username or len(username) > 64 or role not in {"Admin", "Analyst", "Viewer"} or len(password) < 12 or User.query.filter_by(username=username).first(): abort(400)
    u = User(username=username, password_hash=generate_password_hash(password), role=role)
    db.session.add(u); db.session.flush(); record("user_created", actor_id=current_user.id, target_id=u.id, role=role); db.session.commit()
    flash("User created.", "success"); return redirect(url_for("admin.users"))
@bp.post("/users/<int:user_id>/update")
@roles_required("Admin")
def update_user(user_id):
    from flask_login import current_user
    u = db.session.get(User, user_id)
    if not u: abort(404)
    role = request.form.get("role", u.role)
    if role not in {"Admin", "Analyst", "Viewer"}: abort(400)
    if u.id == current_user.id and role != "Admin": abort(400)
    u.role = role; u.is_active = request.form.get("active") == "yes"; u.updated_at = utcnow()
    record("user_updated", actor_id=current_user.id, target_id=u.id, role=role); db.session.commit()
    return redirect(url_for("admin.users"))
@bp.get("/settings")
@roles_required("Admin")
def settings():
    config = DetectionConfiguration.query.first() or DetectionConfiguration()
    return render_template("settings.html", config=config)
@bp.post("/settings")
@roles_required("Admin")
def save_settings():
    from flask_login import current_user
    config = DetectionConfiguration.query.first() or DetectionConfiguration()
    try:
        vals = {"failed_login_threshold": int(request.form["failed_login_threshold"]), "failure_window_minutes": int(request.form["failure_window_minutes"]), "spray_username_threshold": int(request.form["spray_username_threshold"]), "privileged_start_hour": int(request.form["privileged_start_hour"]), "privileged_end_hour": int(request.form["privileged_end_hour"]), "max_upload_bytes": int(request.form["max_upload_bytes"])}
    except (KeyError, ValueError): abort(400)
    bounds = {"failed_login_threshold": (2, 100), "failure_window_minutes": (1, 1440), "spray_username_threshold": (2, 100), "privileged_start_hour": (0, 23), "privileged_end_hour": (0, 23), "max_upload_bytes": (1024, 2097152)}
    if any(not bounds[k][0] <= v <= bounds[k][1] for k,v in vals.items()): abort(400)
    guidance = request.form.get("retention_guidance", "").strip()
    if len(guidance) > 500: abort(400)
    for k,v in vals.items(): setattr(config,k,v)
    config.retention_guidance = guidance or config.retention_guidance; config.updated_by_user_id = current_user.id
    db.session.add(config); record("settings_changed", actor_id=current_user.id); db.session.commit()
    flash("Detection settings saved.", "success"); return redirect(url_for("admin.settings"))
