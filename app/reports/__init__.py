import csv, io
from flask import Blueprint, request, Response, render_template, abort
from flask_login import current_user
from ..decorators import roles_required
from ..extensions import db
from ..models import Finding, ReportExport, ParsedEvent, FindingEventLink
from ..audit import record
bp = Blueprint("reports", __name__, url_prefix="/reports")
def filtered():
    q = Finding.query
    for key, column in [("severity", Finding.severity), ("status", Finding.status), ("rule", Finding.rule_name)]:
        val = request.args.get(key, "")
        if val: q = q.filter(column == val)
    username, source_ip = request.args.get("username", "").strip(), request.args.get("source_ip", "").strip()
    if username or source_ip:
        q = q.join(FindingEventLink).join(ParsedEvent)
        if username: q = q.filter(ParsedEvent.username == username)
        if source_ip: q = q.filter(ParsedEvent.source_ip == source_ip)
        q = q.distinct()
    return q.order_by(Finding.created_at.desc()).all()
def safe_cell(value):
    text = str(value or "")
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text
def markdown_text(value):
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    for marker in ("\\", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", "|", ">"):
        text = text.replace(marker, "\\" + marker)
    return text
@bp.get("")
@roles_required("Admin", "Analyst")
def index(): return render_template("reports.html", findings=filtered())
@bp.get("/export/<fmt>")
@roles_required("Admin", "Analyst")
def export(fmt):
    if fmt not in {"csv", "md", "html"}: abort(404)
    rows = filtered()
    ReportExport(requested_by_user_id=current_user.id, format=fmt, filter_summary="server-side filters", finding_count=len(rows))
    record("report_export", actor_id=current_user.id, format=fmt, count=len(rows)); db.session.commit()
    disclaimer = "Findings are automated indicators and require human analyst validation."
    if fmt == "csv":
        out = io.StringIO(); writer = csv.writer(out); writer.writerow([disclaimer]); writer.writerow(["ID", "Rule", "Severity", "Confidence", "Status", "Evidence"])
        for f in rows: writer.writerow([f.id, safe_cell(f.rule_name), f.severity, f.confidence, f.status, safe_cell(f.evidence_summary)])
        return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=sentinellog-findings.csv"})
    if fmt == "md":
        body = "# SentinelLog Findings\n\n" + disclaimer + "\n\n" + "\n".join(f"- Finding {f.id} ({markdown_text(f.severity)}) {markdown_text(f.rule_name)}: {markdown_text(f.evidence_summary)}" for f in rows)
        return Response(body, mimetype="text/markdown; charset=utf-8", headers={"Content-Disposition": "attachment; filename=sentinellog-findings.md"})
    return render_template("print_report.html", findings=rows, disclaimer=disclaimer)
