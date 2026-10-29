import os
from pathlib import Path
from flask import Flask
from flask_login import current_user
from .config import Config, BASE_DIR
from .extensions import db, login_manager, csrf
from .models import User, DetectionConfiguration

def create_app(test_config=None):
    app = Flask(__name__, instance_path=str(BASE_DIR / "instance"), instance_relative_config=False)
    app.config.from_object(Config)
    if test_config: app.config.update(test_config)
    secret = app.config.get("SECRET_KEY", "")
    if (len(secret) < 32 or secret == "replace-with-a-long-random-secret") and not app.testing:
        raise RuntimeError("Set SECRET_KEY in the environment to a random value with at least 32 characters.")
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app); login_manager.init_app(app); csrf.init_app(app)
    @login_manager.user_loader
    def load_user(user_id): return db.session.get(User, int(user_id))
    from .auth import bp as auth_bp
    from .main import bp as main_bp
    from .analysis import bp as analysis_bp
    from .findings import bp as findings_bp
    from .reports import bp as reports_bp
    from .admin import bp as admin_bp
    app.register_blueprint(auth_bp); app.register_blueprint(main_bp); app.register_blueprint(analysis_bp)
    app.register_blueprint(findings_bp); app.register_blueprint(reports_bp); app.register_blueprint(admin_bp)
    import json
    app.jinja_env.filters["from_json"] = json.loads
    from .errors import register_errors
    register_errors(app)
    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    @app.cli.command("init-db")
    def init_db():
        """Create database tables and safe default detection settings."""
        db.create_all()
        if not DetectionConfiguration.query.first(): db.session.add(DetectionConfiguration()); db.session.commit()
        print("SentinelLog database initialized.")
    @app.cli.command("create-admin")
    def create_admin():
        import getpass
        from werkzeug.security import generate_password_hash
        username = input("Admin username: ").strip()
        if not username or len(username) > 64 or User.query.filter_by(username=username).first():
            print("Invalid or duplicate username."); return
        first = getpass.getpass("Password (minimum 12 characters): ")
        second = getpass.getpass("Repeat password: ")
        if len(first) < 12 or first != second:
            print("Passwords must match and contain at least 12 characters."); return
        user = User(username=username, role="Admin", password_hash=generate_password_hash(first))
        db.session.add(user); db.session.commit()
        print("Local Admin created.")
    @app.get("/health")
    def health(): return {"status": "ok", "service": "SentinelLog"}
    return app
