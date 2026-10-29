from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from flask_login import login_user, logout_user, login_required, current_user
from datetime import datetime, timedelta
from ..extensions import db
from ..models import User, utcnow
from ..audit import record
bp = Blueprint("auth", __name__)
@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated: return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        now = utcnow(); attempts = session.get("login_attempts", [])
        attempts = [x for x in attempts if now - datetime.fromisoformat(x) < timedelta(minutes=10)]
        username = request.form.get("username", "")
        user = User.query.filter_by(username=username).first()
        password = request.form.get("password", "")
        ok = not (len(attempts) >= 8) and user is not None and user.is_active and user.check_password(password)
        if ok:
            login_user(user); user.last_login_at = now; session.pop("login_attempts", None)
            record("login_success", actor_id=user.id); db.session.commit()
            return redirect(url_for("main.dashboard"))
        attempts.append(now.isoformat()); session["login_attempts"] = attempts
        record("login_failure"); db.session.commit()
        flash("Invalid username or password.", "error")
    return render_template("login.html")
@bp.post("/logout")
@login_required
def logout():
    record("logout", actor_id=current_user.id); db.session.commit(); logout_user(); return redirect(url_for("auth.login"))
