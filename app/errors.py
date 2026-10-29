from flask import render_template
from .extensions import db

def register_errors(app):
    @app.errorhandler(403)
    def forbidden(e): return render_template("error.html", title="Access denied", message="You do not have permission to access this page."), 403
    @app.errorhandler(404)
    def missing(e): return render_template("error.html", title="Page not found", message="The requested page is unavailable."), 404
    @app.errorhandler(413)
    def too_large(e): return render_template("error.html", title="File too large", message="The selected file exceeds the 2 MB limit."), 413
    @app.errorhandler(500)
    def server_error(e):
        db.session.rollback()
        return render_template("error.html", title="Something went wrong", message="The request could not be completed safely."), 500
